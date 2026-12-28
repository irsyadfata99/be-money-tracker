import 'dotenv/config'
import bcrypt from 'bcryptjs'
import { PrismaClient } from '@prisma/client'

const db = new PrismaClient()
const { ADMIN_USERNAME: username, ADMIN_PASSWORD: password } = process.env
if (!username || !password) throw new Error('ADMIN_USERNAME / ADMIN_PASSWORD belum diisi')

const passwordHash = await bcrypt.hash(password, 12)
await db.user.upsert({ where: { username }, update: { passwordHash }, create: { username, passwordHash } })
if ((await db.category.count()) === 0) {
  await db.category.createMany({ data: [
    { name: 'Gaji', type: 'IN' }, { name: 'Pemasukan lain', type: 'IN' },
    { name: 'Makan', type: 'OUT' }, { name: 'Transport', type: 'OUT' },
    { name: 'Tagihan', type: 'OUT' }, { name: 'Belanja', type: 'OUT' },
  ] })
}
await db.$disconnect()
