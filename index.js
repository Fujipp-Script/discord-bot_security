// index.js — Treasure Security Bot (Invite/NSFW/Link Guard + Logs + Watchdog + Azure server)
// Node 18+, discord.js v14
// Run: npm i && npm start
require('dotenv').config();
require('./server'); // เปิด HTTP server สำหรับ Azure (healthcheck/keep-alive)

const {
  Client,
  GatewayIntentBits,
  Partials,
  EmbedBuilder
} = require('discord.js');

// ====== ENV CONFIG ======
const TOKEN = process.env.DISCORD_TOKEN;
const WATCH_CHANNEL_IDS = (process.env.WATCH_CHANNEL_IDS || '')
  .split(',').map(s => s.trim()).filter(Boolean);
const LOG_CHANNEL_ID = (process.env.LOG_CHANNEL_ID || '').trim();
const BYPASS_ROLE_IDS = (process.env.BYPASS_ROLE_IDS || '')
  .split(',').map(s => s.trim()).filter(Boolean);

// โหมดกรองลิงก์: off | allowlist | blocklist
const LINK_POLICY = (process.env.LINK_POLICY || 'off').toLowerCase();
const ALLOWED_DOMAINS = (process.env.ALLOWED_DOMAINS || '')
  .split(',').map(s => s.trim().toLowerCase()).filter(Boolean);
const BLOCKED_DOMAINS = (process.env.BLOCKED_DOMAINS || '')
  .split(',').map(s => s.trim().toLowerCase()).filter(Boolean);

// Watchdog (กันบอทค้าง/เด้ง)
const WD_ENABLED = String(process.env.WATCHDOG_ENABLED || 'true').toLowerCase() === 'true';
const WD_INTERVAL = Math.max(15, Number(process.env.WATCHDOG_INTERVAL_SEC || 60)); // วินาที/รอบตรวจ
const WD_STALE = Math.max(120, Number(process.env.WATCHDOG_STALE_SEC || 300));    // วินาทีที่ถือว่าค้าง

// ====== PATTERNS ======
// Discord invite
const INVITE_REGEX =
  /(?:https?:\/\/)?(?:www\.)?(?:discord\.gg|discord(?:app)?\.com\/invite)\/[A-Za-z0-9-_.]+/i;

// NSFW (โดเมนยอดนิยม + คีย์เวิร์ด)
const NSFW_URL_REGEX =
  /\b(pornhub|xvideos|xnxx|onlyfans|redtube|rule34|hentai|erome|f95zone)\b/i;

const NSFW_WORDS = [
  '18+', 'nsfw', 'porn', 'hentai', 'nude', 'sex',
  'หนังโป๊', 'โป๊', 'อนาจาร'
];
const NSFW_WORDS_REGEX = new RegExp(
  `\\b(${NSFW_WORDS.map(w => w.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|')})\\b`,
  'i'
);

// ชื่อไฟล์แนบที่ส่อ NSFW
const NSFW_FILENAME_REGEX = /(porn|hentai|nsfw|18\+|nude|sex)/i;

// ลิงก์ทั่วไป + โดเมนเปล่า (เช่น google.com) และกันรูปแบบอีเมล
const URL_REGEX = /(?:(?:https?:\/\/)|(?:www\.))[\w.-]+(?:\.[a-z]{2,})(?:[^\s<>()]*)/gi;
const BARE_DOMAIN_REGEX = /(?<!@)\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b(?![:@/])/gi;

// ====== STABILITY: Auto-relogin & Watchdog ======
let lastTick = Date.now();
let reloginLock = false;
function tick() { lastTick = Date.now(); }

async function safeRelogin(reason = 'watchdog') {
  if (reloginLock) return;
  reloginLock = true;
  try {
    console.warn(`♻️  Relogin triggered (${reason})`);
    try { await client.destroy(); } catch {}
    await new Promise(r => setTimeout(r, 1500));
    await client.login(TOKEN);
    tick();
  } catch (e) {
    console.error('Relogin error:', e);
  } finally {
    reloginLock = false;
  }
}
function startWatchdog() {
  if (!WD_ENABLED) return;
  setInterval(() => {
    const idleSec = Math.floor((Date.now() - lastTick) / 1000);
    if (idleSec >= WD_STALE) safeRelogin(`watchdog_idle_${idleSec}s`);
  }, WD_INTERVAL * 1000);
}

// ====== CLIENT ======
const client = new Client({
  intents: [
    GatewayIntentBits.Guilds,
    GatewayIntentBits.GuildMembers,   // เช็ค role bypass
    GatewayIntentBits.GuildMessages,
    GatewayIntentBits.MessageContent  // ต้องเปิดใน Dev Portal
  ],
  partials: [Partials.Channel, Partials.Message]
});

// ---- READY (ใช้เฉพาะ clientReady เพื่อเลี่ยง Deprecation/ล็อกซ้ำ)
client.once('clientReady', () => {
  console.log(`✅ Logged in as ${client.user.tag}`);
  console.log(`🔎 Watching channels: ${WATCH_CHANNEL_IDS.join(', ') || '(none)'}`);
  if (!LOG_CHANNEL_ID) console.warn('⚠️ LOG_CHANNEL_ID is empty — no logs will be sent.');
  console.log(`🔗 Link policy: ${LINK_POLICY}${
    LINK_POLICY === 'allowlist' ? ` (allowed: ${ALLOWED_DOMAINS.join(', ') || '-'})` :
    LINK_POLICY === 'blocklist' ? ` (blocked: ${BLOCKED_DOMAINS.join(', ') || '-'})` : ''
  }`);
  tick();
  startWatchdog();
});

// ====== HELPERS ======
function inWatchScope(msg) {
  return WATCH_CHANNEL_IDS.includes(msg.channelId);
}
function hasBypassRole(member) {
  if (!member || !BYPASS_ROLE_IDS.length) return false;
  return member.roles.cache.some(r => BYPASS_ROLE_IDS.includes(r.id));
}
function safeSnippet(text = '', max = 1000) {
  // ป้องกันการ ping + ตัดความยาว
  return text.replace(/@/g, '@\u200b').slice(0, max);
}
async function sendLog(guild, payload) {
  try {
    if (!LOG_CHANNEL_ID) return;
    const ch = await guild.channels.fetch(LOG_CHANNEL_ID).catch(() => null);
    if (!ch) return;

    const embed = new EmbedBuilder()
      .setTitle(payload.title || 'Auto-Moderation')
      .setColor(payload.color || 0xE74C3C)
      .addFields(
        { name: 'User', value: `${payload.userTag} (${payload.userId})`, inline: false },
        { name: 'Channel', value: `<#${payload.channelId}>`, inline: true },
        { name: 'Reason', value: payload.reason || '-', inline: true }
      )
      .setTimestamp(new Date());

    if (payload.messageUrl) {
      embed.addFields({ name: 'Jump', value: `[Open Message](${payload.messageUrl})` });
    }
    if (payload.domain) {
      embed.addFields({ name: 'Domain', value: safeSnippet(payload.domain, 200) });
    }
    if (payload.matched) {
      embed.addFields({ name: 'Matched', value: '```' + safeSnippet(payload.matched, 300) + '```' });
    }
    if (payload.content) {
      embed.addFields({ name: 'Message', value: safeSnippet(payload.content, 1000) || '(empty)' });
    }
    if (payload.attachments?.length) {
      embed.addFields({ name: 'Attachments', value: safeSnippet(payload.attachments.join('\n'), 1000) });
    }

    await ch.send({ embeds: [embed] });
  } catch (e) {
    console.error('sendLog error:', e);
  }
}

// ปรับ host: ตัด www. และเป็นตัวพิมพ์เล็ก
function normHost(host) {
  return (host || '').toLowerCase().replace(/^www\./, '');
}
function hostInList(host, list) {
  const h = normHost(host);
  return list.some(d => h === d || h.endsWith('.' + d));
}
function* extractUrls(text) {
  if (!text) return;
  const seen = new Set();

  // 1) http/https/www
  for (const m of text.matchAll(URL_REGEX)) {
    const raw = m[0];
    let url = raw;
    if (!/^https?:\/\//i.test(url)) url = 'http://' + url; // ให้ URL() parse ได้
    try {
      const u = new URL(url);
      const host = normHost(u.hostname);
      const key = `${host}${u.pathname}${u.search}`;
      if (!seen.has(key)) {
        seen.add(key);
        yield { raw, url, host };
      }
    } catch {}
  }

  // 2) โดเมนเปล่า (google.com) — กันซ้ำกับข้อ 1
  for (const m of text.matchAll(BARE_DOMAIN_REGEX)) {
    const host = normHost(m[0]);
    const key = `${host}/`;
    if (seen.has(key)) continue;
    const url = `http://${host}/`;
    seen.add(key);
    yield { raw: m[0], url, host };
  }
}

function detectViolation(content, attachmentsIter) {
  // 1) Discord invite
  const inviteMatch = content.match(INVITE_REGEX);
  if (inviteMatch) {
    return { type: 'INVITE', matched: inviteMatch[0] };
  }

  // 2) NSFW (url/word/filename)
  const nsfwUrlMatch = content.match(NSFW_URL_REGEX);
  const nsfwWordMatch = content.match(NSFW_WORDS_REGEX);

  const nsfwAttachmentNames = [];
  if (attachmentsIter) {
    for (const att of attachmentsIter.values()) {
      const name = att.name || '';
      if (NSFW_FILENAME_REGEX.test(name)) nsfwAttachmentNames.push(name);
    }
  }
  if (nsfwUrlMatch || nsfwWordMatch || nsfwAttachmentNames.length) {
    return {
      type: 'NSFW',
      matched: nsfwUrlMatch?.[0] || nsfwWordMatch?.[0] || nsfwAttachmentNames.join(', '),
      attachments: nsfwAttachmentNames
    };
  }

  // 3) General Link Policy
  if (LINK_POLICY !== 'off') {
    for (const { raw, host } of extractUrls(content)) {
      if (LINK_POLICY === 'allowlist') {
        if (!hostInList(host, ALLOWED_DOMAINS)) {
          return { type: 'LINK_POLICY', policy: 'allowlist', domain: host, matched: raw };
        }
      } else if (LINK_POLICY === 'blocklist') {
        if (hostInList(host, BLOCKED_DOMAINS)) {
          return { type: 'LINK_POLICY', policy: 'blocklist', domain: host, matched: raw };
        }
      }
    }
  }

  return null;
}

async function moderateIfNeeded(message, isEdit = false) {
  try {
    if (!message?.guild || message.author?.bot) return;
    if (!inWatchScope(message)) return;

    const member = await message.guild.members.fetch(message.author.id).catch(() => null);
    if (hasBypassRole(member)) return;

    const content = (message.content || '').trim();
    const violation = detectViolation(content, message.attachments);
    if (!violation) return;

    await message.delete().catch(() => {});

    // แจ้ง DM ผู้ใช้ (ไม่บังคับสำเร็จ)
    let why = '';
    if (violation.type === 'INVITE') why = 'ลิงก์เชิญ Discord ไม่อนุญาตในห้องนี้';
    else if (violation.type === 'NSFW') why = 'ข้อความ/ลิงก์/ไฟล์เข้าข่าย 18+ / NSFW';
    else if (violation.type === 'LINK_POLICY' && violation.policy === 'allowlist') why = `ลิงก์โดเมน "${violation.domain}" ไม่อยู่ในรายการที่อนุญาต`;
    else if (violation.type === 'LINK_POLICY' && violation.policy === 'blocklist') why = `ลิงก์โดเมน "${violation.domain}" อยู่ในรายการที่ถูกบล็อก`;

    const editNote = isEdit ? ' (หลังแก้ไขข้อความ)' : '';
    message.author?.send(
      `ข้อความของคุณใน <#${message.channelId}> ถูกลบ${editNote} เนื่องจาก ${why} ครับ`
    ).catch(() => {});

    // Log
    await sendLog(message.guild, {
      title:
        violation.type === 'INVITE' ? 'Removed: Discord Invite Link' :
        violation.type === 'NSFW' ? 'Removed: NSFW Content' :
        (violation.policy === 'allowlist' ? 'Removed: Link not in allowlist' : 'Removed: Blocked domain'),
      userTag: message.author.tag,
      userId: message.author.id,
      channelId: message.channelId,
      reason:
        violation.type === 'INVITE' ? 'Invite link detected' :
        violation.type === 'NSFW' ? 'NSFW detected' :
        (violation.policy === 'allowlist' ? 'Link not in allowlist' : 'Domain in blocklist'),
      matched: violation.matched,
      domain: violation.domain,
      content,
      attachments: violation.attachments,
      messageUrl: message.url
    });
  } catch (err) {
    console.error('moderateIfNeeded error:', err);
  } finally {
    tick(); // อัปเดตสัญญาณให้ watchdog รู้ว่ายังทำงาน
  }
}

// ====== EVENTS ======
client.on('messageCreate', moderateIfNeeded);
client.on('messageUpdate', async (_, newMsg) => {
  const msg = newMsg.partial ? await newMsg.fetch().catch(() => null) : newMsg;
  if (msg) await moderateIfNeeded(msg, true);
});

// อัปเดต heartbeat จากกิจกรรมสำคัญ
client.on('messageCreate', tick);
client.on('messageUpdate', tick);
client.on('shardReady', tick);
client.on('shardResume', tick);

// Network/session events
client.on('shardDisconnect', (event, id) => {
  console.warn(`⚠️ shardDisconnect #${id} code=${event?.code}`);
});
client.on('shardReconnecting', (id) => {
  console.warn(`🔄 shardReconnecting #${id}`);
});
client.on('invalidated', () => {
  // เซสชัน invalid → ต้องล็อกอินใหม่
  safeRelogin('invalidated');
});

// Safety logs (กันโปรเซสตาย)
process.on('unhandledRejection', (e) => {
  console.error('UNHANDLED', e);
});
process.on('uncaughtException', (e) => {
  console.error('UNCAUGHT', e);
});
process.on('SIGTERM', () => {
  console.log('🛑 SIGTERM received, shutting down gracefully');
  try { client.destroy(); } catch {}
  process.exit(0);
});

// ====== START ======
if (!TOKEN) {
  console.error('❌ Missing DISCORD_TOKEN in .env');
  process.exit(1);
}
client.login(TOKEN);
