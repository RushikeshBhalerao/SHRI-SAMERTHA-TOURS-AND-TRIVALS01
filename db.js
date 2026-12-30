// DATABASE_URL asel tar PostgreSQL (live), nahi tar local test database (PGlite)
let run;
if (process.env.DATABASE_URL) {
  const { default: pg } = await import('pg');
  const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
  pool.on('error', e => console.error('DB error', e.message));
  run = async (sql, params) => (await pool.query(sql, params)).rows;
} else {
  if (process.env.NODE_ENV === 'production') throw new Error('DATABASE_URL set kara');
  const { PGlite } = await import('@electric-sql/pglite');
  const lite = new PGlite('./data');
  run = async (sql, params) => (await lite.query(sql, params)).rows;
}
export const query = run;

await query(`CREATE TABLE IF NOT EXISTS users(
  id SERIAL PRIMARY KEY, name TEXT NOT NULL, phone TEXT NOT NULL,
  email TEXT NOT NULL UNIQUE, pass TEXT NOT NULL, created_at TIMESTAMPTZ DEFAULT now())`);
await query(`CREATE TABLE IF NOT EXISTS bookings(
  id SERIAL PRIMARY KEY, user_id INT NOT NULL REFERENCES users(id),
  name TEXT, phone TEXT, car TEXT, type TEXT, from_place TEXT, to_place TEXT,
  date TEXT, time TEXT, km INT, pax INT, note TEXT, fare INT,
  status TEXT NOT NULL DEFAULT 'प्रलंबित', created_at TIMESTAMPTZ DEFAULT now())`);
await query(`CREATE TABLE IF NOT EXISTS contacts(
  id SERIAL PRIMARY KEY, name TEXT, phone TEXT, email TEXT, subject TEXT,
  message TEXT, created_at TIMESTAMPTZ DEFAULT now())`);
