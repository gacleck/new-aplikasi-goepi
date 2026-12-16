import express from 'express';
import fs from 'fs';
import net from 'node:net';
import path from 'path';
import { fileURLToPath } from 'url';
import dotenv from 'dotenv';
import {
  buildSignedSandboxWebhook,
  createFintarQrisTransaction,
  FintarWebhookEvent,
  getFintarGatewayMode,
  isDuplicateFintarEvent,
  verifyFintarWebhookSignature,
} from './server/fintarGateway.ts';
import {
  BaristaConfigurableTab,
  getPublicBaristaAccessConfig,
  issuePortalToken,
  PortalRole,
  updateBaristaPosSettings,
  updateSuperAdminPassword,
  verifyBaristaPosAccess,
  verifyPortalToken,
  verifySuperAdminPassword,
} from './server/adminAuth.ts';
import {
  getStoreProfile,
  StoreProfileRecord,
  updateStoreProfileRecord,
} from './server/storeProfile.ts';

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PORT = Number(process.env.PORT || 3000);
const isProduction = process.env.NODE_ENV === 'production';

interface FirebaseConfigFile {
  apiKey?: string;
}

let firebaseApiKey = '';
try {
  const cfgPath = path.resolve(__dirname, 'firebase-applet-config.json');
  if (fs.existsSync(cfgPath)) {
    const parsed = JSON.parse(
      fs.readFileSync(cfgPath, 'utf-8'),
    ) as FirebaseConfigFile;
    firebaseApiKey = parsed.apiKey || '';
  }
} catch {
  firebaseApiKey = '';
}

interface CourierTrackingRecord {
  provider: 'gojek' | 'grab' | 'indriver';
  driverName: string;
  vehiclePlate: string;
  phone: string;
  rating: string;
  stage: 'searching' | 'pickup_outlet' | 'on_the_way' | 'arriving' | 'delivered';
  progressPercent: number;
  currentLocation: { lat: number; lng: number };
  etaMinutes: number;
  distanceKm: number;
  updatedAtIso: string;
}

interface OrderRecord {
  id: string;
  queueNumber: string;
  customerName: string;
  orderType: 'pickup' | 'delivery' | 'dine_in';
  tableNumber: string;
  deliveryAddress?: string;
  deliveryCoords?: { lat: number; lng: number };
  deliveryDistanceKm?: number;
  deliveryEtaMinutes?: number;
  courierProvider?: 'gojek' | 'grab' | 'indriver';
  courierTracking?: CourierTrackingRecord;
  paymentMethod: string;
  status: string;
  items: { name: string; qty: number; unitPrice: number; summary: string }[];
  subtotal: number;
  discount: number;
  pointsDiscount: number;
  deliveryFee: number;
  total: number;
  fintarExternalId?: string;
  fintarPaymentRequestId?: string;
  fintarQrString?: string;
  paidAtIso?: string;
  createdAtIso: string;
}

interface StoreSnapshot {
  orders: OrderRecord[];
  loyaltyConfig: {
    spendUnitRupiah: number;
    pointsPerUnit: number;
  };
  toppingStock: Record<string, boolean>;
  fintarSettings: {
    qrisEnabled: boolean;
    preferredMode: 'sandbox' | 'live';
    merchantName: string;
    expiryMinutes: number;
    autoPlayChimeOnPaid: boolean;
  };
  printerSettings: {
    enabled: boolean;
    connectionType: 'usb_serial' | 'bluetooth_ble' | 'network_lan' | 'browser_print';
    printerName: string;
    paperWidthMm: 58 | 80;
    baudRate: 9600 | 19200 | 38400 | 57600 | 115200;
    lanHost: string;
    lanPort: number;
    autoPrintOnPaid: boolean;
    autoCutPaper: boolean;
    openCashDrawer: boolean;
    printKitchenTicket: boolean;
    copies: number;
    footerNote: string;
  };
}

const serverState: StoreSnapshot = {
  orders: [],
  loyaltyConfig: {
    spendUnitRupiah: 10000,
    pointsPerUnit: 10,
  },
  toppingStock: {
    extraEspresso: true,
    oatMilk: true,
    boba: true,
    jelly: true,
    whippedCream: true,
  },
  fintarSettings: {
    qrisEnabled: true,
    preferredMode: 'sandbox',
    merchantName: 'GOEDANG KOPI BRAGA 17',
    expiryMinutes: 15,
    autoPlayChimeOnPaid: true,
  },
  printerSettings: {
    enabled: true,
    connectionType: 'usb_serial',
    printerName: 'Bar Braga 17 — Thermal POS 58mm',
    paperWidthMm: 58,
    baudRate: 9600,
    lanHost: '192.168.1.200',
    lanPort: 9100,
    autoPrintOnPaid: false,
    autoCutPaper: true,
    openCashDrawer: false,
    printKitchenTicket: true,
    copies: 1,
    footerNote: 'Terima kasih telah ngopi di Jl. Braga No. 17',
  },
};

// Connected SSE clients for instant Kitchen Display & Customer sync
const sseClients = new Set<express.Response>();

function broadcastEvent(eventName: string, payload: unknown) {
  const data = `event: ${eventName}\ndata: ${JSON.stringify(payload)}\n\n`;
  for (const res of sseClients) {
    try {
      res.write(data);
    } catch {
      sseClients.delete(res);
    }
  }
}

function sanitizeCsvCell(value: string | number): string {
  const str = String(value ?? '');
  const trimmed = str.trimStart();
  const safe =
    trimmed.startsWith('=') ||
    trimmed.startsWith('+') ||
    trimmed.startsWith('-') ||
    trimmed.startsWith('@') ||
    trimmed.startsWith('\t') ||
    trimmed.startsWith('\r')
      ? `'${str}`
      : str;
  return `"${safe.replace(/"/g, '""')}"`;
}

async function verifyAdminBearer(
  req: express.Request,
  options?: { allowBarista?: boolean },
): Promise<{
  authorized: boolean;
  role?: PortalRole;
  email?: string;
  viaGoogle?: boolean;
}> {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return { authorized: false };
  }
  const idToken = authHeader.slice(7).trim();
  if (!idToken || idToken.length > 4096) {
    return { authorized: false };
  }

  const portalClaims = verifyPortalToken(idToken);
  if (portalClaims) {
    if (portalClaims.role === 'super_admin') {
      return {
        authorized: true,
        role: 'super_admin',
        email: portalClaims.label,
        viaGoogle: false,
      };
    }
    if (portalClaims.role === 'barista' && options?.allowBarista) {
      return {
        authorized: true,
        role: 'barista',
        email: portalClaims.label,
        viaGoogle: false,
      };
    }
    return { authorized: false };
  }

  if (!firebaseApiKey) {
    return { authorized: false };
  }
  try {
    const resp = await fetch(
      `https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=${encodeURIComponent(firebaseApiKey)}`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ idToken }),
      },
    );
    if (!resp.ok) return { authorized: false };
    const data = (await resp.json()) as {
      users?: { email?: string; emailVerified?: boolean }[];
    };
    const user = data.users?.[0];
    if (
      user &&
      user.email === 'wmpserver@gmail.com' &&
      user.emailVerified === true
    ) {
      return {
        authorized: true,
        role: 'super_admin',
        email: user.email,
        viaGoogle: true,
      };
    }
    return { authorized: false };
  } catch {
    return { authorized: false };
  }
}

function isAllowedPrivateLanTarget(rawHost: string, rawPort: number): {
  valid: boolean;
  host: string;
  port: number;
  reason?: string;
} {
  const host = String(rawHost || '').trim();
  const port = Math.round(Number(rawPort || 9100));
  if (!Number.isInteger(port) || port < 9100 || port > 9109) {
    return {
      valid: false,
      host,
      port,
      reason: 'Port printer LAN dibatasi hanya 9100–9109 untuk keamanan.',
    };
  }
  const ipv4Match = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!ipv4Match) {
    return {
      valid: false,
      host,
      port,
      reason: 'Alamat IP printer LAN harus berupa IPv4 lokal yang valid (mis. 192.168.1.200).',
    };
  }
  const octets = ipv4Match.slice(1).map(Number);
  if (octets.some((o) => !Number.isInteger(o) || o < 0 || o > 255)) {
    return {
      valid: false,
      host,
      port,
      reason: 'Oktet alamat IPv4 tidak valid.',
    };
  }
  const [a, b, c, d] = octets;
  const isRfc1918 =
    a === 10 ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 127 && b === 0 && c === 0 && d === 1);

  if (!isRfc1918) {
    return {
      valid: false,
      host,
      port,
      reason:
        'Hanya IP jaringan lokal outlet (192.168.x.x, 10.x.x.x, 172.16-31.x.x, atau 127.0.0.1) yang diizinkan.',
    };
  }
  return { valid: true, host, port };
}

function writeRawTcpThermal(
  host: string,
  port: number,
  payload: Buffer,
): Promise<void> {
  return new Promise((resolve, reject) => {
    const socket = new net.Socket();
    let settled = false;
    const finish = (err?: Error) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      if (err) reject(err);
      else resolve();
    };
    socket.setTimeout(2500);
    socket.on('timeout', () => {
      finish(
        new Error(
          `Timeout 2.5 detik ke ${host}:${port}. Pastikan server backend satu jaringan LAN dengan printer, atau gunakan mode USB Serial / Bluetooth di browser.`,
        ),
      );
    });
    socket.on('error', (err) => {
      finish(
        new Error(
          `Koneksi TCP ke ${host}:${port} gagal (${err.message}). Gunakan mode USB Serial / Bluetooth jika dashboard diakses lewat internet/cloud.`,
        ),
      );
    });
    socket.connect(port, host, () => {
      if (payload.length === 0) {
        finish();
        return;
      }
      socket.write(payload, (writeErr) => {
        if (writeErr) finish(writeErr);
        else {
          socket.end(() => finish());
        }
      });
    });
  });
}

function processFintarWebhookEvent(event: FintarWebhookEvent): {
  orderId: string;
  status: string;
  paidAtIso?: string;
} {
  const externalId = String(event.data?.external_id || '');
  const paymentReqId = String(event.data?.payment_request_id || '');
  const matched = serverState.orders.find(
    (o) =>
      (externalId && (o.id === externalId || o.fintarExternalId === externalId)) ||
      (paymentReqId && o.fintarPaymentRequestId === paymentReqId),
  );
  const targetId = matched?.id || externalId;

  let nextStatus = 'pending';
  let paidAtIso: string | undefined;
  if (event.type === 'payment.paid') {
    nextStatus = 'pending';
    paidAtIso = String(event.data?.paid_at || new Date().toISOString());
  } else if (
    event.type === 'payment.expired' ||
    event.type === 'payment.failed'
  ) {
    nextStatus = 'cancelled';
  }

  if (matched) {
    serverState.orders = serverState.orders.map((o) =>
      o.id === matched.id
        ? {
            ...o,
            status: nextStatus,
            paidAtIso: paidAtIso ?? o.paidAtIso,
          }
        : o,
    );
  }

  broadcastEvent('order_status', {
    orderId: targetId,
    externalId,
    status: nextStatus,
    paidAtIso,
    paidVia: 'Fintar QRIS',
    eventId: event.id,
    eventType: event.type,
  });

  return { orderId: targetId, status: nextStatus, paidAtIso };
}

async function startServer() {
  const app = express();
  app.set('trust proxy', true);

  // IMPORTANT: Mount Fintar webhook BEFORE express.json() so raw payload bytes
  // are preserved verbatim for HMAC-SHA256 Fintar-Signature-V1 verification.
  app.post(
    '/api/webhooks/fintar',
    express.raw({ type: 'application/json', limit: '256kb' }),
    (req, res) => {
      const rawBody = Buffer.isBuffer(req.body)
        ? req.body.toString('utf8')
        : '';
      const sigHeader = req.header('Fintar-Signature-V1');
      const check = verifyFintarWebhookSignature(rawBody, sigHeader);
      if (!check.valid) {
        return res.status(401).json({
          error: check.reason || 'Signature webhook Fintar tidak valid.',
        });
      }

      let event: FintarWebhookEvent;
      try {
        event = JSON.parse(rawBody) as FintarWebhookEvent;
      } catch {
        return res.status(400).json({ error: 'Payload JSON webhook tidak valid.' });
      }

      const eventId = String(req.header('Fintar-Event-Id') || event.id || '');
      if (isDuplicateFintarEvent(eventId)) {
        return res.status(200).json({ ok: true, deduplicated: true, eventId });
      }

      const result = processFintarWebhookEvent(event);
      return res.status(200).json({
        ok: true,
        eventId,
        type: event.type,
        orderId: result.orderId,
        status: result.status,
      });
    },
  );

  app.use(express.json({ limit: '1mb' }));

  app.get('/api/health', (_req, res) => {
    res.json({
      status: 'ok',
      outlet: 'Goedang Kopi Braga — Jl. Braga No. 17, Bandung',
      sseClients: sseClients.size,
      fintar: getFintarGatewayMode(),
      timestamp: new Date().toISOString(),
    });
  });

  app.get('/api/payments/fintar/status', (_req, res) => {
    res.json({
      ok: true,
      ...getFintarGatewayMode(),
      settings: serverState.fintarSettings,
      webhookPath: '/api/webhooks/fintar',
    });
  });

  app.get('/api/payments/fintar/settings', (_req, res) => {
    const gw = getFintarGatewayMode();
    res.json({
      ok: true,
      settings: {
        ...serverState.fintarSettings,
        hasApiKey: gw.hasApiKey,
        hasWebhookSecret: gw.hasWebhookSecret,
        serverMode: gw.mode,
      },
      webhookPath: '/api/webhooks/fintar',
    });
  });

  app.put('/api/payments/fintar/settings', async (req, res) => {
    const authCheck = await verifyAdminBearer(req);
    if (!authCheck.authorized) {
      return res
        .status(401)
        .json({ error: 'Akses admin terverifikasi diperlukan.' });
    }
    const body = req.body as Partial<StoreSnapshot['fintarSettings']> | undefined;
    const merchantName =
      String(body?.merchantName || serverState.fintarSettings.merchantName)
        .toUpperCase()
        .replace(/[^A-Z0-9 ._-]/g, '')
        .trim()
        .slice(0, 25) || 'GOEDANG KOPI BRAGA 17';
    const expiryMinutes = Math.max(
      5,
      Math.min(60, Math.round(Number(body?.expiryMinutes ?? 15))),
    );
    const preferredMode =
      body?.preferredMode === 'live' ? 'live' : 'sandbox';

    serverState.fintarSettings = {
      qrisEnabled: Boolean(body?.qrisEnabled ?? true),
      preferredMode,
      merchantName,
      expiryMinutes,
      autoPlayChimeOnPaid: Boolean(body?.autoPlayChimeOnPaid ?? true),
    };

    const gw = getFintarGatewayMode();
    const enriched = {
      ...serverState.fintarSettings,
      hasApiKey: gw.hasApiKey,
      hasWebhookSecret: gw.hasWebhookSecret,
      serverMode: gw.mode,
    };
    broadcastEvent('fintar_settings', enriched);
    return res.json({ ok: true, settings: enriched });
  });

  app.get('/api/payments/fintar/orders/:orderId/status', (req, res) => {
    const orderId = String(req.params.orderId || '').trim().slice(0, 64);
    const found = serverState.orders.find(
      (o) => o.id === orderId || o.fintarExternalId === orderId,
    );
    if (!found) {
      return res.status(404).json({ ok: false, error: 'Order tidak ditemukan.' });
    }
    return res.json({
      ok: true,
      orderId: found.id,
      status: found.status,
      paid: found.status !== 'awaiting_payment' && found.status !== 'cancelled',
      paidAtIso: found.paidAtIso || null,
      paymentRequestId: found.fintarPaymentRequestId || null,
    });
  });

  app.post('/api/payments/fintar/qris', async (req, res) => {
    if (!serverState.fintarSettings.qrisEnabled) {
      return res.status(403).json({
        error: 'Pembayaran QRIS Fintar sedang dinonaktifkan oleh admin outlet.',
      });
    }

    const body = req.body as {
      orderId?: string;
      amount?: number;
      customerName?: string;
      customerEmail?: string;
      items?: { name?: string; price?: number; quantity?: number }[];
    };

    const orderId = String(body?.orderId || '').trim().slice(0, 64);
    const amount = Math.round(Number(body?.amount || 0));
    if (!orderId || !Number.isFinite(amount) || amount < 100) {
      return res.status(400).json({
        error: 'orderId dan nominal transaksi (>= Rp100) wajib diisi.',
      });
    }

    const items = Array.isArray(body?.items) && body.items.length > 0
      ? body.items.slice(0, 20).map((it) => ({
          name: String(it.name || 'Menu Goedang Kopi Braga').slice(0, 80),
          price: Math.max(100, Math.round(Number(it.price || amount))),
          quantity: Math.max(1, Math.min(50, Math.round(Number(it.quantity || 1)))),
        }))
      : [
          {
            name: `Pesanan Goedang Kopi Braga (${orderId})`,
            price: amount,
            quantity: 1,
          },
        ];

    try {
      const tx = await createFintarQrisTransaction({
        orderId,
        externalId: orderId,
        amount,
        merchantName: serverState.fintarSettings.merchantName,
        expiryMinutes: serverState.fintarSettings.expiryMinutes,
        items,
        customer: {
          name: String(body?.customerName || 'Pelanggan Braga').slice(0, 80),
          email:
            typeof body?.customerEmail === 'string' &&
            body.customerEmail.includes('@')
              ? body.customerEmail.slice(0, 120)
              : undefined,
        },
      });

      serverState.orders = serverState.orders.map((o) =>
        o.id === orderId
          ? {
              ...o,
              fintarExternalId: tx.externalId,
              fintarPaymentRequestId: tx.paymentRequestId,
              fintarQrString: tx.qrString,
            }
          : o,
      );

      return res.status(201).json({ ok: true, ...tx });
    } catch (err) {
      return res.status(502).json({
        error:
          err instanceof Error
            ? err.message
            : 'Gagal membuat QRIS melalui Fintar.',
      });
    }
  });

  app.post('/api/payments/fintar/simulate-webhook', (req, res) => {
    const gatewayInfo = getFintarGatewayMode();
    if (gatewayInfo.mode === 'live') {
      return res.status(403).json({
        error: 'Simulasi webhook dinonaktifkan pada mode Live Fintar.',
      });
    }
    const orderId = String(req.body?.orderId || '').trim().slice(0, 64);
    const amount = Math.max(100, Math.round(Number(req.body?.amount || 0)));
    const customerName = String(req.body?.customerName || 'Pelanggan Braga').slice(
      0,
      80,
    );
    const paymentRequestId =
      typeof req.body?.paymentRequestId === 'string'
        ? req.body.paymentRequestId.slice(0, 64)
        : undefined;

    if (!orderId) {
      return res.status(400).json({ error: 'orderId wajib diisi.' });
    }

    const signed = buildSignedSandboxWebhook({
      externalId: orderId,
      paymentRequestId,
      amount,
      customerName,
    });
    const verified = verifyFintarWebhookSignature(
      signed.rawBody,
      signed.signatureHeader,
      signed.secretUsed,
    );
    if (!verified.valid) {
      return res.status(500).json({ error: verified.reason });
    }

    isDuplicateFintarEvent(signed.eventId);
    const result = processFintarWebhookEvent(signed.event);
    return res.status(200).json({
      ok: true,
      verifiedSignature: true,
      eventId: signed.eventId,
      signatureHeader: signed.signatureHeader,
      orderId: result.orderId,
      status: result.status,
      paidAtIso: result.paidAtIso,
    });
  });

  // Real-time Server-Sent Events stream
  app.get('/api/events', (req, res) => {
    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache');
    res.setHeader('Connection', 'keep-alive');
    res.flushHeaders();

    sseClients.add(res);
    res.write(
      `event: connected\ndata: ${JSON.stringify({
        ok: true,
        loyaltyConfig: serverState.loyaltyConfig,
        baristaAccessConfig: getPublicBaristaAccessConfig(),
        storeProfile: getStoreProfile(),
      })}\n\n`,
    );

    const keepAlive = setInterval(() => {
      try {
        res.write(': ping\n\n');
      } catch {
        clearInterval(keepAlive);
      }
    }, 25000);

    req.on('close', () => {
      clearInterval(keepAlive);
      sseClients.delete(res);
    });
  });

  // Public customer order submission relay (validates payload & notifies Kitchen Display via SSE)
  app.post('/api/orders', (req, res) => {
    const body = req.body as Partial<OrderRecord> | undefined;
    if (
      !body ||
      typeof body.id !== 'string' ||
      typeof body.queueNumber !== 'string' ||
      typeof body.customerName !== 'string' ||
      !Array.isArray(body.items) ||
      body.items.length === 0 ||
      body.items.length > 20 ||
      typeof body.total !== 'number' ||
      body.total < 0
    ) {
      return res.status(400).json({ error: 'Payload pesanan tidak valid.' });
    }

    const validOrderTypes = ['pickup', 'delivery', 'dine_in'];
    const orderType = validOrderTypes.includes(String(body.orderType))
      ? (body.orderType as OrderRecord['orderType'])
      : 'pickup';

    const validCouriers = ['gojek', 'grab', 'indriver'] as const;
    const courierProvider = validCouriers.includes(
      String(body.courierProvider) as (typeof validCouriers)[number],
    )
      ? (body.courierProvider as 'gojek' | 'grab' | 'indriver')
      : undefined;

    const validDeliveryCoords =
      body.deliveryCoords &&
      typeof body.deliveryCoords.lat === 'number' &&
      typeof body.deliveryCoords.lng === 'number' &&
      Number.isFinite(body.deliveryCoords.lat) &&
      Number.isFinite(body.deliveryCoords.lng)
        ? {
            lat: Number(body.deliveryCoords.lat.toFixed(6)),
            lng: Number(body.deliveryCoords.lng.toFixed(6)),
          }
        : undefined;

    const record: OrderRecord = {
      id: body.id.slice(0, 64),
      queueNumber: body.queueNumber.slice(0, 16),
      customerName: body.customerName.slice(0, 80),
      orderType,
      tableNumber: String(body.tableNumber || '').slice(0, 16),
      deliveryAddress: body.deliveryAddress
        ? String(body.deliveryAddress).slice(0, 220)
        : undefined,
      deliveryCoords: validDeliveryCoords,
      deliveryDistanceKm:
        typeof body.deliveryDistanceKm === 'number' &&
        Number.isFinite(body.deliveryDistanceKm)
          ? Math.max(0.1, Math.min(50, Number(body.deliveryDistanceKm)))
          : undefined,
      deliveryEtaMinutes:
        typeof body.deliveryEtaMinutes === 'number' &&
        Number.isFinite(body.deliveryEtaMinutes)
          ? Math.max(1, Math.min(180, Math.round(body.deliveryEtaMinutes)))
          : undefined,
      courierProvider,
      courierTracking: body.courierTracking
        ? {
            provider: courierProvider || 'gojek',
            driverName: String(body.courierTracking.driverName || '').slice(0, 60),
            vehiclePlate: String(body.courierTracking.vehiclePlate || '').slice(0, 20),
            phone: String(body.courierTracking.phone || '').slice(0, 24),
            rating: String(body.courierTracking.rating || '4.9').slice(0, 6),
            stage: (['searching', 'pickup_outlet', 'on_the_way', 'arriving', 'delivered'].includes(
              String(body.courierTracking.stage),
            )
              ? body.courierTracking.stage
              : 'searching') as CourierTrackingRecord['stage'],
            progressPercent: Math.max(
              0,
              Math.min(100, Math.round(Number(body.courierTracking.progressPercent || 0))),
            ),
            currentLocation: {
              lat: Number(body.courierTracking.currentLocation?.lat ?? -6.917464),
              lng: Number(body.courierTracking.currentLocation?.lng ?? 107.609522),
            },
            etaMinutes: Math.max(0, Math.round(Number(body.courierTracking.etaMinutes || 12))),
            distanceKm: Math.max(0, Number(body.courierTracking.distanceKm || 1)),
            updatedAtIso: String(
              body.courierTracking.updatedAtIso || new Date().toISOString(),
            ),
          }
        : undefined,
      paymentMethod: String(body.paymentMethod || 'QRIS').slice(0, 24),
      status: String(body.status || 'pending').slice(0, 24),
      items: body.items.slice(0, 20).map((it) => ({
        name: String(it.name || '').slice(0, 80),
        qty: Math.max(1, Math.min(50, Number(it.qty || 1))),
        unitPrice: Math.max(0, Number(it.unitPrice || 0)),
        summary: String(it.summary || '').slice(0, 180),
      })),
      subtotal: Math.max(0, Number(body.subtotal || 0)),
      discount: Math.max(0, Number(body.discount || 0)),
      pointsDiscount: Math.max(0, Number(body.pointsDiscount || 0)),
      deliveryFee: Math.max(0, Number(body.deliveryFee || 0)),
      total: Math.max(0, Number(body.total)),
      createdAtIso: String(body.createdAtIso || new Date().toISOString()),
    };

    serverState.orders = [
      record,
      ...serverState.orders.filter((o) => o.id !== record.id),
    ].slice(0, 200);

    broadcastEvent('new_order', record);
    return res.status(201).json({ ok: true, order: record });
  });

  // Server-side Reverse Geocoding proxy (avoids browser CORS & protects key usage)
  app.post('/api/maps/reverse-geocode', async (req, res) => {
    const lat = Number(req.body?.lat);
    const lng = Number(req.body?.lng);
    if (
      !Number.isFinite(lat) ||
      !Number.isFinite(lng) ||
      lat < -12 ||
      lat > 7 ||
      lng < 94 ||
      lng > 142
    ) {
      return res.status(400).json({ error: 'Koordinat lokasi Indonesia tidak valid.' });
    }

    const mapsKey = process.env.VITE_GOOGLE_MAPS_API_KEY || '';
    if (!mapsKey) {
      return res.status(200).json({
        ok: false,
        formattedAddress: `Titik GPS (${lat.toFixed(5)}, ${lng.toFixed(5)})`,
      });
    }

    try {
      const v4Url = new URL('https://geocode.googleapis.com/v4/geocode/location');
      v4Url.searchParams.append('location.latitude', String(lat));
      v4Url.searchParams.append('location.longitude', String(lng));
      v4Url.searchParams.append('languageCode', 'id');

      const v4Res = await fetch(v4Url.toString(), {
        method: 'GET',
        headers: {
          'Content-Type': 'application/json',
          'X-Goog-Api-Key': mapsKey,
          'X-Goog-FieldMask':
            'results.placeId,results.formattedAddress,results.addressComponents',
          'X-Goog-Maps-Solution-ID': 'gmp_mcp_codeassist_v1_aistudio',
        },
      });

      if (v4Res.status === 429) {
        return res.status(429).json({
          ok: false,
          quotaExceeded: true,
          error: 'RESOURCE_EXHAUSTED',
        });
      }

      if (v4Res.ok) {
        const data = (await v4Res.json()) as {
          results?: { placeId?: string; formattedAddress?: string }[];
        };
        const top = data.results?.[0];
        if (top?.formattedAddress) {
          return res.json({
            ok: true,
            placeId: top.placeId || null,
            formattedAddress: top.formattedAddress,
          });
        }
      }

      // Secondary standard Geocoding REST check
      const legacyUrl = new URL('https://maps.googleapis.com/maps/api/geocode/json');
      legacyUrl.searchParams.append('latlng', `${lat},${lng}`);
      legacyUrl.searchParams.append('language', 'id');
      legacyUrl.searchParams.append('key', mapsKey);

      const legacyRes = await fetch(legacyUrl.toString());
      if (legacyRes.status === 429) {
        return res.status(429).json({
          ok: false,
          quotaExceeded: true,
          error: 'RESOURCE_EXHAUSTED',
        });
      }
      if (legacyRes.ok) {
        const legacyData = (await legacyRes.json()) as {
          status?: string;
          results?: { place_id?: string; formatted_address?: string }[];
        };
        if (legacyData.status === 'OVER_QUERY_LIMIT') {
          return res.status(429).json({
            ok: false,
            quotaExceeded: true,
            error: 'RESOURCE_EXHAUSTED',
          });
        }
        const first = legacyData.results?.[0];
        if (first?.formatted_address) {
          return res.json({
            ok: true,
            placeId: first.place_id || null,
            formattedAddress: first.formatted_address,
          });
        }
      }

      return res.json({
        ok: false,
        formattedAddress: `Titik GPS (${lat.toFixed(5)}, ${lng.toFixed(5)})`,
      });
    } catch {
      return res.json({
        ok: false,
        formattedAddress: `Titik GPS (${lat.toFixed(5)}, ${lng.toFixed(5)})`,
      });
    }
  });

  // Server-side Routes API v2 fallback proxy for courier route distance & ETA
  app.post('/api/maps/route', async (req, res) => {
    const oLat = Number(req.body?.origin?.lat);
    const oLng = Number(req.body?.origin?.lng);
    const dLat = Number(req.body?.destination?.lat);
    const dLng = Number(req.body?.destination?.lng);
    if (
      !Number.isFinite(oLat) ||
      !Number.isFinite(oLng) ||
      !Number.isFinite(dLat) ||
      !Number.isFinite(dLng)
    ) {
      return res.status(400).json({ error: 'Koordinat asal dan tujuan wajib diisi.' });
    }

    const mapsKey = process.env.VITE_GOOGLE_MAPS_API_KEY || '';
    if (!mapsKey) {
      return res.status(503).json({ error: 'Google Maps API key belum dikonfigurasi.' });
    }

    try {
      const routeRes = await fetch(
        'https://routes.googleapis.com/directions/v2:computeRoutes',
        {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-Goog-Api-Key': mapsKey,
            'X-Goog-FieldMask':
              'routes.duration,routes.distanceMeters,routes.polyline.encodedPolyline',
            'X-Goog-Maps-Solution-ID': 'gmp_mcp_codeassist_v1_aistudio',
          },
          body: JSON.stringify({
            origin: {
              location: { latLng: { latitude: oLat, longitude: oLng } },
            },
            destination: {
              location: { latLng: { latitude: dLat, longitude: dLng } },
            },
            travelMode: 'TWO_WHEELER',
            routingPreference: 'TRAFFIC_AWARE',
            languageCode: 'id-ID',
            units: 'METRIC',
          }),
        },
      );

      if (routeRes.status === 429) {
        return res.status(429).json({
          ok: false,
          quotaExceeded: true,
          error: 'RESOURCE_EXHAUSTED',
        });
      }

      if (!routeRes.ok) {
        const errPayload = await routeRes.json().catch(() => ({}));
        return res.status(routeRes.status).json({ ok: false, error: errPayload });
      }

      const routeJson = (await routeRes.json()) as {
        routes?: {
          distanceMeters?: number;
          duration?: string;
          polyline?: { encodedPolyline?: string };
        }[];
      };
      const best = routeJson.routes?.[0];
      if (!best) {
        return res.status(404).json({ ok: false, error: 'Rute tidak ditemukan.' });
      }
      const durationSec = Number(String(best.duration || '0s').replace('s', '')) || 600;
      return res.json({
        ok: true,
        distanceMeters: best.distanceMeters || 0,
        durationSeconds: durationSec,
        encodedPolyline: best.polyline?.encodedPolyline || null,
      });
    } catch {
      return res.status(502).json({ ok: false, error: 'Gagal menghitung rute.' });
    }
  });

  // Real-time courier telemetry & dispatch sync across Admin & Customer UI
  app.post('/api/orders/:id/courier', (req, res) => {
    const orderId = String(req.params.id || '').trim().slice(0, 64);
    const body = req.body as Partial<CourierTrackingRecord> | undefined;
    if (!orderId || !body) {
      return res.status(400).json({ error: 'Data pelacakan kurir tidak valid.' });
    }
    const validCouriers = ['gojek', 'grab', 'indriver'] as const;
    const validStages = [
      'searching',
      'pickup_outlet',
      'on_the_way',
      'arriving',
      'delivered',
    ] as const;
    const provider = validCouriers.includes(
      String(body.provider) as (typeof validCouriers)[number],
    )
      ? (body.provider as (typeof validCouriers)[number])
      : 'gojek';
    const stage = validStages.includes(
      String(body.stage) as (typeof validStages)[number],
    )
      ? (body.stage as (typeof validStages)[number])
      : 'on_the_way';

    const tracking: CourierTrackingRecord = {
      provider,
      driverName: String(body.driverName || 'Kurir Braga').slice(0, 60),
      vehiclePlate: String(body.vehiclePlate || 'D 4821 VBK').slice(0, 20),
      phone: String(body.phone || '+62 813-2091-4412').slice(0, 24),
      rating: String(body.rating || '4.9').slice(0, 6),
      stage,
      progressPercent: Math.max(0, Math.min(100, Math.round(Number(body.progressPercent ?? 0)))),
      currentLocation: {
        lat: Number(body.currentLocation?.lat ?? -6.917464),
        lng: Number(body.currentLocation?.lng ?? 107.609522),
      },
      etaMinutes: Math.max(0, Math.round(Number(body.etaMinutes ?? 10))),
      distanceKm: Math.max(0, Number(Number(body.distanceKm ?? 1).toFixed(2))),
      updatedAtIso: new Date().toISOString(),
    };

    serverState.orders = serverState.orders.map((o) =>
      o.id === orderId
        ? { ...o, courierProvider: provider, courierTracking: tracking }
        : o,
    );
    broadcastEvent('courier_update', { orderId, courierTracking: tracking });
    return res.json({ ok: true, orderId, courierTracking: tracking });
  });

  app.get('/api/loyalty/config', (_req, res) => {
    res.json({
      loyaltyConfig: serverState.loyaltyConfig,
      toppingStock: serverState.toppingStock,
    });
  });

  // Admin Portal Password Auth & Super-Admin Controlled Barista POS Access
  app.get('/api/admin/access-config', (_req, res) => {
    return res.json({
      ok: true,
      config: getPublicBaristaAccessConfig(),
    });
  });

  app.post('/api/admin/login-password', (req, res) => {
    const password = String(req.body?.password || '');
    if (!verifySuperAdminPassword(password)) {
      return res.status(401).json({
        ok: false,
        error: 'Password Super Admin / Pemilik tidak cocok.',
      });
    }
    const token = issuePortalToken('super_admin', 'Super Admin / Pemilik');
    return res.json({
      ok: true,
      token,
      role: 'super_admin',
      label: 'Super Admin / Pemilik',
    });
  });

  app.post('/api/admin/open-barista', (req, res) => {
    const pin = typeof req.body?.pin === 'string' ? req.body.pin : undefined;
    const check = verifyBaristaPosAccess(pin);
    if (!check.allowed) {
      return res.status(check.status).json({
        ok: false,
        error: check.error,
      });
    }
    const config = getPublicBaristaAccessConfig();
    const token = issuePortalToken('barista', 'Barista POS');
    return res.json({
      ok: true,
      token,
      role: 'barista',
      label: 'Barista POS',
      config,
    });
  });

  app.put('/api/admin/access-settings', async (req, res) => {
    const authCheck = await verifyAdminBearer(req);
    if (!authCheck.authorized || authCheck.role !== 'super_admin') {
      return res.status(401).json({
        ok: false,
        error: 'Hanya Super Admin / Pemilik yang dapat mengatur akses POS Barista.',
      });
    }
    const body = req.body as
      | {
          enabled?: boolean;
          requirePin?: boolean;
          newPin?: string;
          allowedTabs?: BaristaConfigurableTab[];
        }
      | undefined;

    const updated = updateBaristaPosSettings(
      {
        enabled: body?.enabled,
        requirePin: body?.requirePin,
        newPin: body?.newPin,
        allowedTabs: body?.allowedTabs,
      },
      authCheck.email || 'Super Admin / Pemilik',
    );
    if (!updated.ok || !updated.config) {
      return res.status(400).json({ ok: false, error: updated.error });
    }
    broadcastEvent('admin_access_config', updated.config);
    return res.json({ ok: true, config: updated.config });
  });

  app.put('/api/admin/password', async (req, res) => {
    const authCheck = await verifyAdminBearer(req);
    if (!authCheck.authorized || authCheck.role !== 'super_admin') {
      return res.status(401).json({
        ok: false,
        error: 'Hanya Super Admin / Pemilik yang dapat mengubah password ini.',
      });
    }
    const result = updateSuperAdminPassword({
      currentPassword: String(req.body?.currentPassword || ''),
      newPassword: String(req.body?.newPassword || ''),
      bypassCurrentCheck: Boolean(authCheck.viaGoogle),
    });
    if (!result.ok) {
      return res.status(400).json({ ok: false, error: result.error });
    }
    return res.json({
      ok: true,
      message: 'Password Super Admin / Pemilik berhasil diperbarui.',
    });
  });

  // Store Profile (Tentang Kami, Alamat Gerai, Kontak Gerai) managed by Super Admin
  app.get('/api/store/profile', (_req, res) => {
    return res.json({
      ok: true,
      profile: getStoreProfile(),
    });
  });

  app.put('/api/store/profile', async (req, res) => {
    const authCheck = await verifyAdminBearer(req);
    if (!authCheck.authorized || authCheck.role !== 'super_admin') {
      return res.status(401).json({
        ok: false,
        error:
          'Hanya Super Admin / Pemilik yang dapat mengubah profil, alamat, dan kontak gerai.',
      });
    }
    const patch = (req.body || {}) as Partial<StoreProfileRecord>;
    const updated = updateStoreProfileRecord(
      patch,
      authCheck.email || 'Super Admin / Pemilik',
    );
    if (!updated.ok || !updated.profile) {
      return res.status(400).json({ ok: false, error: updated.error });
    }
    broadcastEvent('store_profile', updated.profile);
    return res.json({ ok: true, profile: updated.profile });
  });

  // Protected Admin routes (verified Firebase Admin token or Super Admin/Barista portal token)
  app.patch('/api/orders/:id/status', async (req, res) => {
    const authCheck = await verifyAdminBearer(req, { allowBarista: true });
    if (!authCheck.authorized) {
      return res.status(401).json({ error: 'Akses admin terverifikasi diperlukan.' });
    }
    const orderId = String(req.params.id || '').slice(0, 64);
    const status = String(req.body?.status || '');
    const allowed = [
      'awaiting_payment',
      'pending',
      'brewing',
      'ready',
      'completed',
      'cancelled',
    ];
    if (!allowed.includes(status)) {
      return res.status(400).json({ error: 'Status pesanan tidak valid.' });
    }
    serverState.orders = serverState.orders.map((o) =>
      o.id === orderId ? { ...o, status } : o,
    );
    broadcastEvent('order_status', { orderId, status });
    return res.json({ ok: true, orderId, status });
  });

  app.put('/api/loyalty/config', async (req, res) => {
    const authCheck = await verifyAdminBearer(req);
    if (!authCheck.authorized) {
      return res.status(401).json({ error: 'Akses admin terverifikasi diperlukan.' });
    }
    const spendUnitRupiah = Math.max(
      1000,
      Math.min(1000000, Number(req.body?.spendUnitRupiah || 10000)),
    );
    const pointsPerUnit = Math.max(
      1,
      Math.min(500, Number(req.body?.pointsPerUnit || 10)),
    );
    serverState.loyaltyConfig = { spendUnitRupiah, pointsPerUnit };
    broadcastEvent('loyalty_config', serverState.loyaltyConfig);
    return res.json({ ok: true, loyaltyConfig: serverState.loyaltyConfig });
  });

  app.put('/api/toppings/stock', async (req, res) => {
    const authCheck = await verifyAdminBearer(req, { allowBarista: true });
    if (!authCheck.authorized) {
      return res.status(401).json({ error: 'Akses admin terverifikasi diperlukan.' });
    }
    const key = String(req.body?.key || '');
    const inStock = Boolean(req.body?.inStock);
    if (!Object.prototype.hasOwnProperty.call(serverState.toppingStock, key)) {
      return res.status(400).json({ error: 'Topping tidak ditemukan.' });
    }
    serverState.toppingStock[key] = inStock;
    broadcastEvent('topping_stock', serverState.toppingStock);
    return res.json({ ok: true, toppingStock: serverState.toppingStock });
  });

  app.get('/api/printer/settings', (_req, res) => {
    return res.json({
      ok: true,
      settings: serverState.printerSettings,
    });
  });

  app.put('/api/printer/settings', async (req, res) => {
    const authCheck = await verifyAdminBearer(req);
    if (!authCheck.authorized) {
      return res
        .status(401)
        .json({ error: 'Akses admin terverifikasi diperlukan.' });
    }

    const body = req.body as Partial<StoreSnapshot['printerSettings']> | undefined;
    const validTypes = [
      'usb_serial',
      'bluetooth_ble',
      'network_lan',
      'browser_print',
    ] as const;
    const connectionType = validTypes.includes(
      String(body?.connectionType) as (typeof validTypes)[number],
    )
      ? (body!.connectionType as (typeof validTypes)[number])
      : 'usb_serial';

    const validBauds = [9600, 19200, 38400, 57600, 115200] as const;
    const rawBaud = Number(body?.baudRate ?? 9600);
    const baudRate = validBauds.includes(rawBaud as (typeof validBauds)[number])
      ? (rawBaud as (typeof validBauds)[number])
      : 9600;

    const lanPort = Math.max(
      9100,
      Math.min(9109, Math.round(Number(body?.lanPort ?? 9100))),
    );
    const lanHost = String(body?.lanHost || '192.168.1.200')
      .replace(/[^0-9.]/g, '')
      .slice(0, 15) || '192.168.1.200';

    serverState.printerSettings = {
      enabled: Boolean(body?.enabled ?? true),
      connectionType,
      printerName:
        String(body?.printerName || 'Bar Braga 17 — Thermal POS 58mm')
          .trim()
          .slice(0, 60) || 'Bar Braga 17 — Thermal POS 58mm',
      paperWidthMm: Number(body?.paperWidthMm) === 80 ? 80 : 58,
      baudRate,
      lanHost,
      lanPort,
      autoPrintOnPaid: Boolean(body?.autoPrintOnPaid ?? false),
      autoCutPaper: Boolean(body?.autoCutPaper ?? true),
      openCashDrawer: Boolean(body?.openCashDrawer ?? false),
      printKitchenTicket: Boolean(body?.printKitchenTicket ?? true),
      copies: Math.max(1, Math.min(3, Math.round(Number(body?.copies ?? 1)))),
      footerNote:
        String(
          body?.footerNote || 'Terima kasih telah ngopi di Jl. Braga No. 17',
        )
          .trim()
          .slice(0, 100) || 'Terima kasih telah ngopi di Jl. Braga No. 17',
    };

    broadcastEvent('printer_settings', serverState.printerSettings);
    return res.json({ ok: true, settings: serverState.printerSettings });
  });

  app.post('/api/printer/test-network', async (req, res) => {
    const authCheck = await verifyAdminBearer(req, { allowBarista: true });
    if (!authCheck.authorized) {
      return res
        .status(401)
        .json({ error: 'Akses admin terverifikasi diperlukan.' });
    }
    const target = isAllowedPrivateLanTarget(
      String(req.body?.host ?? serverState.printerSettings.lanHost),
      Number(req.body?.port ?? serverState.printerSettings.lanPort),
    );
    if (!target.valid) {
      return res.status(400).json({ ok: false, error: target.reason });
    }
    try {
      await writeRawTcpThermal(target.host, target.port, Buffer.alloc(0));
      return res.json({
        ok: true,
        message: `Printer LAN ${target.host}:${target.port} merespons dan siap cetak ESC/POS.`,
      });
    } catch (err) {
      return res.status(502).json({
        ok: false,
        error:
          err instanceof Error
            ? err.message
            : 'Gagal menghubungi printer LAN outlet.',
      });
    }
  });

  app.post('/api/printer/print-network', async (req, res) => {
    const authCheck = await verifyAdminBearer(req, { allowBarista: true });
    if (!authCheck.authorized) {
      return res
        .status(401)
        .json({ error: 'Akses admin terverifikasi diperlukan.' });
    }
    const target = isAllowedPrivateLanTarget(
      String(req.body?.host ?? serverState.printerSettings.lanHost),
      Number(req.body?.port ?? serverState.printerSettings.lanPort),
    );
    if (!target.valid) {
      return res.status(400).json({ ok: false, error: target.reason });
    }
    const rawBase64 = String(req.body?.rawBase64 || '');
    if (!rawBase64 || rawBase64.length > 90000) {
      return res.status(400).json({
        ok: false,
        error: 'Payload ESC/POS tidak valid atau melebihi batas 64KB.',
      });
    }
    const buffer = Buffer.from(rawBase64, 'base64');
    if (buffer.length === 0 || buffer.length > 65536) {
      return res.status(400).json({
        ok: false,
        error: 'Data biner ESC/POS kosong atau terlalu besar.',
      });
    }
    try {
      await writeRawTcpThermal(target.host, target.port, buffer);
      return res.json({
        ok: true,
        message: `Terkirim ${buffer.length} byte ESC/POS ke ${target.host}:${target.port}.`,
      });
    } catch (err) {
      return res.status(502).json({
        ok: false,
        error:
          err instanceof Error
            ? err.message
            : 'Gagal mengirim data ESC/POS ke printer LAN.',
      });
    }
  });

  app.post('/api/reports/export.csv', async (req, res) => {
    const authCheck = await verifyAdminBearer(req);
    if (!authCheck.authorized) {
      return res.status(401).json({ error: 'Akses admin terverifikasi diperlukan.' });
    }
    const rows = Array.isArray(req.body?.orders)
      ? (req.body.orders as OrderRecord[])
      : serverState.orders;

    const headers = [
      'No Antrean',
      'Waktu',
      'Pelanggan',
      'Tipe Pesan',
      'Meja',
      'Pembayaran',
      'Status',
      'Item',
      'Subtotal',
      'Diskon',
      'Potongan Poin',
      'Ongkir',
      'Total',
    ];
    const lines = [headers.map(sanitizeCsvCell).join(',')];
    for (const o of rows.slice(0, 500)) {
      const itemSummary = (o.items || [])
        .map((i) => `${i.qty}x ${i.name}`)
        .join('; ');
      lines.push(
        [
          o.queueNumber,
          o.createdAtIso,
          o.customerName,
          o.orderType,
          o.tableNumber || '-',
          o.paymentMethod,
          o.status,
          itemSummary,
          o.subtotal,
          o.discount,
          o.pointsDiscount,
          o.deliveryFee,
          o.total,
        ]
          .map(sanitizeCsvCell)
          .join(','),
      );
    }
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader(
      'Content-Disposition',
      'attachment; filename="laporan-goedang-kopi-braga.csv"',
    );
    return res.send('\uFEFF' + lines.join('\n'));
  });

  if (!isProduction) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Goedang Kopi Braga server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer();
