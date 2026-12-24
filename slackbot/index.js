require('dotenv').config();
const express = require('express');
const crypto = require('crypto');
const { WebClient } = require('@slack/web-api');

const app = express();
const slack = new WebClient(process.env.SLACK_BOT_TOKEN);

app.use(express.json({
  verify: (req, res, buf) => {
    req.rawBody = buf.toString('utf8');
  }
}));

function verifyGitHubSignature(req) {
  const sig = req.headers['x-hub-signature-256'];
  if (!sig || !process.env.GITHUB_WEBHOOK_SECRET) return false;
  const hmac = crypto.createHmac('sha256', process.env.GITHUB_WEBHOOK_SECRET);
  const digest = `sha256=${hmac.update(req.rawBody).digest('hex')}`;
  try {
    return crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(digest));
  } catch {
    return false;
  }
}

function verifySlackSignature(req) {
  const timestamp = req.headers['x-slack-request-timestamp'];
  const slackSig = req.headers['x-slack-signature'];
  if (!timestamp || !slackSig || !process.env.SLACK_SIGNING_SECRET) return false;
  if (Math.abs(Math.floor(Date.now() / 1000) - Number(timestamp)) > 300) return false;

  const baseString = `v0:${timestamp}:${req.rawBody}`;
  const hmac = crypto.createHmac('sha256', process.env.SLACK_SIGNING_SECRET);
  const mySig = `v0=${hmac.update(baseString).digest('hex')}`;
  try {
    return crypto.timingSafeEqual(Buffer.from(mySig), Buffer.from(slackSig));
  } catch {
    return false;
  }
}

async function getCommitStats(repoFullName, sha) {
  const headers = {
    Accept: 'application/vnd.github+json',
    'User-Agent': 'slack-github-bot'
  };
  if (process.env.GITHUB_TOKEN) {
    headers.Authorization = `Bearer ${process.env.GITHUB_TOKEN}`;
  }

  const res = await fetch(`https://api.github.com/repos/${repoFullName}/commits/${sha}`, { headers });
  if (!res.ok) return { additions: 0, deletions: 0, total: 0 };
  const data = await res.json();
  return data.stats || { additions: 0, deletions: 0, total: 0 };
}

async function getSlackDisplayName(userId) {
  try {
    const info = await slack.users.info({ user: userId });
    return info.user.profile.display_name || info.user.real_name || info.user.name || userId;
  } catch {
    return userId;
  }
}

async function forwardToN8n(displayName, message) {
  const formatted = `*${displayName}: * ${message}`;
  await fetch(process.env.N8N_WEBHOOK_URL, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ message: formatted })
  });
}

app.get('/api/health', (req, res) => res.status(200).send('OK'));

app.post('/api/github', async (req, res) => {
  if (!verifyGitHubSignature(req)) {
    return res.status(401).send('Invalid GitHub signature');
  }

  if (req.headers['x-github-event'] !== 'push') {
    return res.status(200).send('Ignored non-push event');
  }

  const { ref, repository, commits = [] } = req.body;
  const branch = (ref || '').replace('refs/heads/', '');

  if (commits.length === 0) {
    return res.status(200).send('No commits in push');
  }

  try {
    for (const commit of commits) {
      const stats = await getCommitStats(repository.full_name, commit.id);
      const added = stats.additions || 0;
      const removed = stats.deletions || 0;
      const net = added - removed;
      const netStr = net >= 0 ? `+${net}` : `${net}`;
      const username = commit.author?.username || commit.author?.name || 'unknown';
      const firstLineMsg = (commit.message || '').split('\n')[0];

      await slack.chat.postMessage({
        channel: process.env.SLACK_CHANNEL_ID,
        text: `New commit on ${repository.full_name} (${branch}) by ${username}: ${firstLineMsg}`,
        blocks: [
          {
            type: 'section',
            text: {
              type: 'mrkdwn',
              text: `*<${commit.url}|${commit.id.slice(0, 7)}>* on \`${repository.full_name}\` (\`${branch}\`) by *${username}*\n>${firstLineMsg.replace(/\n/g, '\n>')}`
            }
          },
          {
            type: 'context',
            elements: [
              {
                type: 'mrkdwn',
                text: `*+${added}* added  |  *-${removed}* removed  |  *${netStr}* net change`
              }
            ]
          }
        ]
      });
    }
    res.status(200).send('OK');
  } catch (err) {
    console.error('GitHub webhook error:', err);
    res.status(500).send('Internal Server Error');
  }
});

app.post('/api/slack/events', async (req, res) => {
  if (req.body.type === 'url_verification') {
    return res.status(200).json({ challenge: req.body.challenge });
  }

  if (!verifySlackSignature(req)) {
    return res.status(401).send('Invalid Slack signature');
  }

  if (req.headers['x-slack-retry-num']) {
    return res.status(200).send('Ignored retry');
  }

  const event = req.body.event;
  if (!event || event.bot_id || !event.text || !event.user) {
    return res.status(200).send('Ignored');
  }

  const isAppMention = event.type === 'app_mention';
  const isChannelMention = event.type === 'message' && !event.subtype && event.text.includes('<!channel>');

  if (isAppMention || isChannelMention) {
    try {
      const displayName = await getSlackDisplayName(event.user);
      const cleanMessage = event.text
        .replace(/<@[A-Z0-9]+>/g, '')
        .replace(/<!channel>/g, '@channel')
        .trim();

      await forwardToN8n(displayName, cleanMessage);
    } catch (err) {
      console.error('n8n forward error:', err);
    }
  }

  res.status(200).send('OK');
});

if (require.main === module) {
  const PORT = process.env.PORT || 3000;
  app.listen(PORT, () => console.log(`Running on port ${PORT}`));
}

module.exports = app;
