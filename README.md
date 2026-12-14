# mcp-yandex-storage

MCP-сервер Yandex Object Storage для агентов. Главная задача: **получить публичную ссылку на файл** (фото и XML для Автозагрузки Авито), которую реально отдаёт файл, а не HTML-страницу.

Инструменты `storage_*` (10): `buckets_list`, `bucket_access`, `publish_from_url`, `put_text`, `put_base64`, `list`, `head`, `get_text`, `set_public`, `delete`, `check_url`. Загрузка проверяет содержимое по байтам (`expect=image|xml` отклоняет HTML) и после записи открывает ссылку без авторизации.

## Как это работает
- Stateless MCP по HTTP (JSON) в Yandex Cloud Function за API Gateway.
- Auth: IAM-токен в `Authorization: Bearer` (роутер сам обменивает ключ сервисного аккаунта на токен, как у Toolkit) или `X-YaCloud-SubjectToken`. Object Storage принимает IAM-токен в заголовке `X-YaCloud-SubjectToken`, статические ключи не нужны. Сервисному аккаунту нужна роль `storage.editor` на каталог бакета.
- `publish_from_url` качает только https, проверяет адрес (частные и link-local сети запрещены, перенаправления проверяются на каждом шаге), лимит 3 МБ (потолок тела Cloud Functions ~3,5 МБ).

## Разработка
```
npm ci && npm run check && npm test && npm run build
npm run dev   # http://127.0.0.1:8787/mcp
```
## Деплой
Пуш в `main` → GitHub Actions (проверки, тесты, сборка, функция, шлюз, смоук). Секрет `YC_SA_JSON_CREDENTIALS`, переменные `YC_FOLDER_ID`, `YC_FUNCTION_NAME`, `YC_GATEWAY_NAME`.
