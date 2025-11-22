RG="treasure-rg"
APP="treasure-security"

az webapp config appsettings set -g "$RG" -n "$APP" --settings \
DISCORD_TOKEN="" \
WATCH_CHANNEL_IDS="1397781505375338526" \
LOG_CHANNEL_ID="1409731900569817198" \
BYPASS_ROLE_IDS="1398048049858740364" \
LINK_POLICY="allowlist" \
ALLOWED_DOMAINS="" \
BLOCKED_DOMAINS="bit.ly,tinyurl.com,shorturl.at" \
WATCHDOG_ENABLED="true" \
WATCHDOG_INTERVAL_SEC="60" \
WATCHDOG_STALE_SEC="300" \
SCM_DO_BUILD_DURING_DEPLOYMENT="true" \
WEBSITE_NODE_DEFAULT_VERSION="~18"

zip -r deploy.zip . -x "node_modules/*" ".git/*" ".env" ".github/*" "*.log" "tests/*" ".DS_Store"
az webapp deploy -g "$RG" -n "$APP" --src-path deploy.zip --type zip
az webapp restart -g "$RG" -n "$APP"
az webapp log tail -g "$RG" -n "$APP"
