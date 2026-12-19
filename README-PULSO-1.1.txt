PULSO 1.1 — GitHub Pages + Cloudflare Worker + D1 (без Supabase)

ПАПКИ
  github-pages/       -> файлы сайта. index.html лежит прямо в корне (кладёшь в репозиторий Pulso)
  cloudflare-worker/  -> worker.js, wrangler.toml, schema.sql, migrations/
  tests/              -> автотесты (для разработчика, на сайт не загружать)
Секреты не хранить в GitHub. SESSION_SECRET остаётся только в Cloudflare.

ТЕКУЩАЯ ПРОВЕРЕННАЯ ИНФРАСТРУКТУРА
  GitHub: tabigat-studio/Pulso (main)
  Worker: pulso
  API: https://pulso.mrmalyuskinyt.workers.dev
  D1: pulso-db
  Привязки Worker: DB и PULSO_DB -> pulso-db
  Worker health endpoint: /api/health

ВАЖНО: СОСТОЯНИЕ OWNER
  Публичное имя единственного владельца проекта: Daniel.
  Реальная роль OWNER хранится в D1, таблица user_roles.
  Подтверждённое Daniel соответствие аккаунтов (19.12.2026):
  malyuskinyt@gmail.com — Daniel; аккаунт malyuskinyt уже имеет роль OWNER в D1.
  mrdanielytb@gmail.com — MalyuskinYT; аккаунт mrdanielytb имеет роль USER.
  Роль OWNER уже назначена правильному аккаунту. Перенос роли не требуется.
  Не меняй роли и OWNER_EMAIL без отдельной необходимости и явного запроса.
  Передача роли в будущем должна быть атомарной и проверяться на сервере.
  Нельзя считать display_name/username самостоятельным доказательством личности.

ШАГ 1. БАЗА D1
  Cloudflare -> Storage & Databases -> D1 -> pulso-db.
  Не запускай schema.sql или миграции повторно на рабочей базе без проверки схемы.
  Перед изменениями сделай резервную копию/экспорт D1 и проверь целевую среду.

ШАГ 2. WORKER
  Worker: pulso.
  Существующая привязка DB и PULSO_DB к pulso-db сохранена.
  SESSION_SECRET — Secret, уже есть. Не меняй его: все действующие сессии будут отозваны.
  Не добавляй секреты в GitHub и не публикуй их в сообщениях.
  OWNER_EMAIL и OWNER_SETUP_CODE сейчас не подтверждены как настроенные в Worker.
  Не предполагай, что email-проверка или восстановление пароля реально отправляют письма:
  сначала проверь наличие Resend-переменных и домена.

ШАГ 3. САЙТ
  GitHub -> tabigat-studio/Pulso.
  Адрес Worker должен соответствовать PULSO_CONFIG.apiUrl в github-pages/index.html.
  Не заменяй рабочий фронтенд целиком без проверки текущей версии и smoke-тестов.

ШАГ 4. РОЛИ
  OWNER — единственный владелец, Daniel.
  SENIOR_MOD — старший модератор.
  MOD — модератор.
  JUNIOR_MOD — младший модератор.
  USER — пользователь.
  Только OWNER назначает и снимает модераторов.
  Проверенное соответствие на 19.12.2026: malyuskinyt@gmail.com — Daniel (OWNER); mrdanielytb@gmail.com — MalyuskinYT (USER). Перенос роли не требуется.

ПОЧТА
  Настоящая отправка писем требует настроенного почтового провайдера и подтверждённого домена.
  Проверка на тестовом сервере не доказывает доставку реальных писем.

ИЗВЕСТНЫЕ ОГРАНИЧЕНИЯ ИЗ ПРЕДЫДУЩЕЙ СБОРКИ
  - Реальное время — опрос примерно раз в 6 секунд, не WebSocket.
  - Не реализованы голосовые/видеозвонки, вход через Google/Apple/телефон и некоторые
    внешние embed/share функции.
  - Старые аккаунты Supabase не переносятся.
  - Часть реляционных таблиц существует в схеме, но интерфейс использует pulso_docs.
  - Автотесты предыдущей сборки были локальными; они не заменяют тестирование production D1
    и реальной почтовой доставки.
