#!/bin/sh
# Карточки для ссылок (og:image) 1200×630: снимает card.html на обоих языках в
# public/assets/og-ru.png и og-en.png. Нужен Chrome или Chromium (CHROME=путь) и ImageMagick.
# Запускать после смены знака, текста карточки или снимка дашборда; результат коммитится.
set -eu
cd "$(dirname "$0")"
chrome=${CHROME:-$(command -v google-chrome-stable || command -v chromium || command -v chromium-browser)}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
for lang in ru en; do
  "$chrome" --headless=new --no-sandbox --hide-scrollbars --force-device-scale-factor=1 \
    --window-size=1200,630 --virtual-time-budget=4000 --user-data-dir="$tmp/profile" \
    --screenshot="$tmp/$lang.png" "file://$PWD/card.html?lang=$lang" >/dev/null 2>&1
  # Палитра в 256 цветов: карточка весит втрое меньше, на плоских цветах разницы не видно.
  magick "$tmp/$lang.png" -strip -dither FloydSteinberg -colors 256 -define png:compression-level=9 \
    "PNG8:../public/assets/og-$lang.png"
  echo "og-$lang.png: $(magick identify -format '%wx%h' "../public/assets/og-$lang.png"), $(wc -c < "../public/assets/og-$lang.png") байт"
done
