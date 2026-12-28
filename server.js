import 'dotenv/config'
import express from 'express'
import cookieParser from 'cookie-parser'
import rateLimit from 'express-rate-limit'
import bcrypt from 'bcryptjs'
import jwt from 'jsonwebtoken'
import { z } from 'zod'
import { PrismaClient } from '@prisma/client'

const { JWT_SECRET, PORT = 4000, NODE_ENV } = process.env
if (!JWT_SECRET || JWT_SECRET.length < 32) throw new Error('JWT_SECRET minimal 32 karakter')

const db = new PrismaClient()
const app = express()
app.set('trust proxy', 1)
app.use(express.json({ limit: '10kb' }), cookieParser())

const cookie = { httpOnly: true, sameSite: 'strict', secure: NODE_ENV === 'production' }
const fail = (res, code, error) => res.status(code).json({ error })
const id = (req) => z.coerce.number().int().positive().parse(req.params.id)

const Category = z.object({ name: z.string().trim().min(1).max(40), type: z.enum(['IN', 'OUT']) })
const Tx = z.object({
  amount: z.number().int().positive().max(2_000_000_000),
  note: z.string().trim().max(200).default(''),
  date: z.string().date().transform((d) => new Date(d)),
  categoryId: z.number().int().positive(),
})

app.post('/api/login', rateLimit({ windowMs: 15 * 60_000, limit: 10, skipSuccessfulRequests: true }), async (req, res) => {
  const { username, password } = z.object({ username: z.string(), password: z.string() }).parse(req.body)
  const user = await db.user.findUnique({ where: { username } })
  if (!user || !(await bcrypt.compare(password, user.passwordHash))) return fail(res, 401, 'Username atau password salah')
  const token = jwt.sign({ sub: String(user.id) }, JWT_SECRET, { expiresIn: '30d' })
  res.cookie('token', token, { ...cookie, maxAge: 30 * 864e5 }).json({ ok: true })
})
app.post('/api/logout', (req, res) => res.clearCookie('token', cookie).json({ ok: true }))

app.use('/api', (req, res, next) => {
  try { jwt.verify(req.cookies.token, JWT_SECRET); next() }
  catch { fail(res, 401, 'Silakan login') }
})

app.get('/api/categories', async (req, res) => res.json(await db.category.findMany({ orderBy: { name: 'asc' } })))
app.post('/api/categories', async (req, res) => res.json(await db.category.create({ data: Category.parse(req.body) })))
app.put('/api/categories/:id', async (req, res) => {
  const data = Category.parse(req.body)
  const old = await db.category.findUniqueOrThrow({ where: { id: id(req) }, include: { _count: { select: { transactions: true } } } })
  if (old.type !== data.type && old._count.transactions) return fail(res, 409, 'Jenis tidak bisa diubah, kategori sudah dipakai')
  res.json(await db.category.update({ where: { id: old.id }, data }))
})
app.delete('/api/categories/:id', async (req, res) => {
  await db.category.delete({ where: { id: id(req) } })
  res.json({ ok: true })
})

app.get('/api/transactions', async (req, res) =>
  res.json(await db.transaction.findMany({ include: { category: true }, orderBy: [{ date: 'desc' }, { id: 'desc' }] })))
app.post('/api/transactions', async (req, res) => res.json(await db.transaction.create({ data: Tx.parse(req.body) })))
app.put('/api/transactions/:id', async (req, res) =>
  res.json(await db.transaction.update({ where: { id: id(req) }, data: Tx.parse(req.body) })))
app.delete('/api/transactions/:id', async (req, res) => {
  await db.transaction.delete({ where: { id: id(req) } })
  res.json({ ok: true })
})

app.get('/api/summary', async (req, res) => {
  const total = async (type) =>
    Number((await db.transaction.aggregate({ _sum: { amount: true }, where: { category: { type } } }))._sum.amount ?? 0)
  const [income, expense] = await Promise.all([total('IN'), total('OUT')])
  res.json({ income, expense, balance: income - expense })
})

app.use((err, req, res, next) => {
  if (err instanceof z.ZodError) return fail(res, 400, 'Data tidak valid')
  if (err.code === 'P2002') return fail(res, 409, 'Nama sudah dipakai')
  if (err.code === 'P2003') return fail(res, 409, 'Kategori masih dipakai transaksi')
  if (err.code === 'P2025') return fail(res, 404, 'Data tidak ditemukan')
  console.error(err)
  fail(res, 500, 'Server bermasalah, coba lagi')
})

app.listen(PORT, '127.0.0.1', () => console.log(`API di port ${PORT}`))
