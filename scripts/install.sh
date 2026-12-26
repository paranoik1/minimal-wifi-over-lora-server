#!/usr/bin/env bash
# -e - завершение скрипта после возникновения ошибки непредвиденной
# -u - завершение скрипта при обращении к несуществующей переменной
# -o pipefail - если команда используется в конвеере, считать весь конвеер с ошибкой, если скрипт окончил выполнение с ошибкой
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd -- "$SCRIPT_DIR/.." && pwd)"

SERVICE_FILE="$PROJECT_DIR/minimal-wifi-over-lora.service"
SERVICE_NAME="$(basename -- "$SERVICE_FILE")"
TARGET="/etc/systemd/system/$SERVICE_NAME"

WEB_SERVICE_FILE="$PROJECT_DIR/mwol-web-panel.service"
WEB_SERVICE_NAME="$(basename -- "$WEB_SERVICE_FILE")"
WEB_TARGET="/etc/systemd/system/$WEB_SERVICE_NAME"
WEB_SCRIPT="$PROJECT_DIR/src/web/web_server.py"

# Определяем интерпретатор Python
detect_python() {
  if command -v poetry >/dev/null 2>&1; then
    local p
    # || true нужен для того, чтобы скрипт не упал с ошибкой, если вдруг poetry env вернет ошибку
    # Ниже в условии мы просто проверяем результат команды
    p="$( cd "$PROJECT_DIR" && poetry env info --executable 2>/dev/null || true )"
    # -n - non-empty
    # -x - file exists and executable
    if [[ -n "$p" && -x "$p" ]]; then
        printf '%s\n' "$p"
        return 0
    fi
  fi

  if [[ -x "$PROJECT_DIR/.venv/bin/python" ]]; then
    printf '%s\n' "$PROJECT_DIR/.venv/bin/python"
    return 0
  fi

  if command -v python3 >/dev/null 2>&1; then
    command -v python3
    return 0
  fi
  if command -v python >/dev/null 2>&1; then
    command -v python
    return 0
  fi
  return 1
}

if ! PYTHON_BIN="$(detect_python)"; then
  echo "Ошибка: не удалось найти Python (ни Poetry env, ни .venv, ни в PATH)" >&2
  exit 1
fi

EXECUTABLE="$PYTHON_BIN $PROJECT_DIR/src/main.py"


if [[ ! -f "$SERVICE_FILE" ]]; then
  echo "Не найден файл сервиса: $SERVICE_FILE" >&2
  exit 1
fi

if [[ ! -f "$PROJECT_DIR/src/main.py" ]]; then
  echo "Не найден main.py: $PROJECT_DIR/src/main.py" >&2
  exit 1
fi


TMP_FILE="$(mktemp)"
# регистрируем команду, которая выполнится после определенного сигнала (EXIT в данном случае)
# Тобиш - после того, как программа выйдет (не важно с каким кодом), tmp файл будет удален
trap 'rm -f "$TMP_FILE"' EXIT

sed -e "s|^WorkingDirectory=.*|WorkingDirectory=$PROJECT_DIR|" \
    -e "s|^ExecStart=.*|ExecStart=$EXECUTABLE|" \
    "$SERVICE_FILE" > "$TMP_FILE"


sudo install -m 0644 "$TMP_FILE" "$TARGET"
sudo systemctl daemon-reload
sudo systemctl enable --now "$SERVICE_NAME"

echo "Сервис установлен и запущен: $SERVICE_NAME"
echo "  WorkingDirectory : $PROJECT_DIR"
echo "  ExecStart        : $EXECUTABLE"
echo ""
echo "Проверка статуса : sudo systemctl status $SERVICE_NAME"
echo "Просмотр логов   : sudo journalctl -u $SERVICE_NAME -f"

echo ""
read -r -p "Установить веб-панель ($WEB_SERVICE_NAME)? [y/N]: " INSTALL_WEB_PANEL || INSTALL_WEB_PANEL=""

case "$INSTALL_WEB_PANEL" in
  [yY]|[yY][eE][sS]|д|[дД]|да|Да)
    if [[ ! -f "$WEB_SERVICE_FILE" ]]; then
      echo "Не найден файл сервиса веб-панели: $WEB_SERVICE_FILE" >&2
      exit 1
    fi

    if [[ ! -f "$WEB_SCRIPT" ]]; then
      echo "Не найден веб-сервер: $WEB_SCRIPT" >&2
      exit 1
    fi

    WEB_EXECUTABLE="$PYTHON_BIN $WEB_SCRIPT"

    sed -e "s|^WorkingDirectory=.*|WorkingDirectory=$PROJECT_DIR|" \
        -e "s|^ExecStart=.*|ExecStart=$WEB_EXECUTABLE|" \
        "$WEB_SERVICE_FILE" > "$TMP_FILE"

    sudo install -m 0644 "$TMP_FILE" "$WEB_TARGET"
    sudo systemctl daemon-reload
    sudo systemctl enable --now "$WEB_SERVICE_NAME"

    echo "Сервис веб-панели установлен и запущен: $WEB_SERVICE_NAME"
    echo "  WorkingDirectory : $PROJECT_DIR"
    echo "  ExecStart        : $WEB_EXECUTABLE"
    echo ""
    echo "Проверка статуса : sudo systemctl status $WEB_SERVICE_NAME"
    echo "Просмотр логов   : sudo journalctl -u $WEB_SERVICE_NAME -f"
    ;;
  *)
    echo "Установка веб-панели пропущена."
    ;;
esac
