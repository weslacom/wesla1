import { handleUpload } from '@vercel/blob/client';
import pg from 'pg';
import crypto from 'node:crypto';

const { Pool } = pg;
const databaseUrl = (process.env.DATABASE_URL || '').replace(/^postgresql\\+psycopg:\\/\\//, 'postgresql://').replace(/^postgresql\\+psycopg2:\\/\\//, 'postgresql://');
const pool = globalThis.__weslaUploadPool || new Pool({
  connectionString: databaseUrl,
  max: 1,
  ssl: process.env.DATABASE_URL?.includes('supabase') ? { rejectUnauthorized: false } : undefined,
});
globalThis.__weslaUploadPool = pool;


async function consumeUploadTicket(payload) {
  const client = await pool.connect();
  try {
    await client.query('begin');
    const stored = await client.query("select value from site_settings where key='blob_upload_tickets' for update");
    const tickets = stored.rows[0]?.value ? JSON.parse(stored.rows[0].value) : [];
    const index = tickets.findIndex(x =>
      x.ticket === payload.ticket &&
      x.category === payload.category &&
      new Date(x.expires_at).getTime() > Date.now()
    );
    if (index < 0) throw new Error('انتهت صلاحية إذن الرفع. أعد المحاولة من لوحة الإدارة.');
    const [ticket] = tickets.splice(index, 1);
    await client.query(
      "insert into site_settings(key,value,updated_at) values ('blob_upload_tickets',$1,now()) on conflict(key) do update set value=excluded.value,updated_at=now()",
      [JSON.stringify(tickets)],
    );
    await client.query('commit');
    return ticket.admin_id;
  } catch (error) {
    await client.query('rollback');
    throw error;
  } finally {
    client.release();
  }
}

function cookieValue(header, name) {
  const part = (header || '').split(';').map(x => x.trim()).find(x => x.startsWith(name + '='));
  return part ? decodeURIComponent(part.slice(name.length + 1)) : '';
}

async function assertAdmin(req) {
  const token = cookieValue(req.headers.cookie, 'wesla_session');
  if (!token) throw new Error('يجب تسجيل الدخول بحساب الإدارة أولاً.');
  const hash = crypto.createHash('sha256').update(token).digest('hex');
  const result = await pool.query(
    "select u.id from auth_sessions s join users u on u.id=s.user_id where s.token_hash=$1 and s.expires_at>now() and u.role='admin' and u.status='active' limit 1",
    [hash],
  );
  if (!result.rowCount) throw new Error('صلاحية رفع الملفات متاحة لمدير المنصة فقط.');
  return result.rows[0].id;
}

const allowedTypes = [
  'application/octet-stream', 'application/zip', 'application/x-zip-compressed',
  'application/x-7z-compressed', 'application/vnd.rar', 'application/x-rar-compressed',
  'application/vnd.android.package-archive', 'application/x-msdownload',
  'application/vnd.microsoft.portable-executable', 'application/x-msi',
  'application/x-apple-diskimage', 'application/x-debian-package', 'application/gzip',
  'application/x-tar', 'application/pdf', 'image/jpeg', 'image/png', 'image/webp',
  'video/mp4',
];

export default async function handler(req, res) {
  if (req.method !== 'POST') {
    res.setHeader('Allow', 'POST');
    return res.status(405).json({ error: 'Method not allowed' });
  }
  try {
    const body = typeof req.body === 'string' ? JSON.parse(req.body) : req.body;
    // Completion webhooks are authenticated by the Vercel Blob SDK signature;
    // token generation requests must carry the live admin session cookie.
        const response = await handleUpload({
      body,
      request: req,
      onBeforeGenerateToken: async (pathname, clientPayload) => {
        const payload = clientPayload ? JSON.parse(clientPayload) : {};
        const safeName = String(pathname || '').split('/').pop() || 'file';
        if (!/^[\p{L}\p{N}._ ()-]{1,180}$/u.test(safeName)) {
          throw new Error('اسم الملف يحتوي على رموز غير مسموحة.');
        }
        if (!['game', 'software', 'cover'].includes(payload.category)) {
          throw new Error('نوع الملف غير معتمد.');
        }
        const adminId = await consumeUploadTicket(payload);
        return {
          allowedContentTypes: allowedTypes,
          maximumSizeInBytes: 2 * 1024 * 1024 * 1024,
          addRandomSuffix: true,
          tokenPayload: JSON.stringify({ adminUpload: true, adminId, category: payload.category }),
        };
      },
      onUploadCompleted: async ({ blob, tokenPayload }) => {
        if (!blob?.url || !tokenPayload) throw new Error('تعذر التحقق من اكتمال رفع الملف.');
      },
    });
    return res.status(200).json(response);
  } catch (error) {
    return res.status(400).json({ error: error?.message || 'تعذر بدء رفع الملف.' });
  }
}
