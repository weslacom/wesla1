import { handleUpload } from '@vercel/blob/client';
import pg from 'pg';
import crypto from 'node:crypto';

const { Pool } = pg;
const pool = globalThis.__weslaUploadPool || new Pool({
  connectionString: process.env.DATABASE_URL,
  max: 1,
  ssl: process.env.DATABASE_URL?.includes('supabase') ? { rejectUnauthorized: false } : undefined,
});
globalThis.__weslaUploadPool = pool;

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
    if (body?.type !== 'blob.upload-completed') await assertAdmin(req);
    const response = await handleUpload({
      body,
      request: req,
      onBeforeGenerateToken: async (pathname, clientPayload) => {
        const payload = clientPayload ? JSON.parse(clientPayload) : {};
        const safeName = String(pathname || '').split('/').pop() || 'file';
        if (!/^[\\p{L}\\p{N}._ ()-]{1,180}$/u.test(safeName)) {
          throw new Error('اسم الملف يحتوي على رموز غير مسموحة.');
        }
        if (!['game', 'software', 'cover'].includes(payload.category)) {
          throw new Error('نوع الملف غير معتمد.');
        }
        return {
          allowedContentTypes: allowedTypes,
          maximumSizeInBytes: 2 * 1024 * 1024 * 1024,
          addRandomSuffix: true,
          tokenPayload: JSON.stringify({ adminUpload: true, category: payload.category }),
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
