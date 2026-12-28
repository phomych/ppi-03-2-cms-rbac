# Система управління статтями з ролями

Практична робота 3, частина 2, варіант 1.

Статті, чотири ролі з різними правами, захист чужих статей і журнал відмов. Node.js 24, TypeScript, Express 5, PostgreSQL 16. Реєстрацію та вхід узято з [практичної 3.1](https://github.com/phomych/ppi-03-1-blog-auth).

## Ролі та дозволи

| Операція | `admin` | `editor` | `author` | `reader` |
|---|---|---|---|---|
| Читати опубліковані статті | ✅ | ✅ | ✅ | ✅ |
| Читати чернетки | ✅ | ✅ | лише свої | ❌ |
| Створити статтю | ✅ | ✅ | ✅ | ❌ |
| Редагувати статтю | ✅ | ✅ | лише свою | ❌ |
| Публікувати статтю | ✅ | ✅ | ❌ | ❌ |
| Видалити статтю | ✅ | ❌ | лише свою чернетку | ❌ |
| Керувати користувачами, читати журнал | ✅ | ❌ | ❌ | ❌ |

Нові користувачі отримують роль `reader`. Інші ролі призначає адміністратор, змінити власну роль він не може.

## Як це працює

- **Дозволи** описано однією таблицею `MATRIX` у `src/rbac.ts`. Чого в ній немає, те заборонено.
- **`authenticate`** перевіряє access token і читає користувача з бази, тому нова роль діє одразу.
- **`authorize(permission)`** перевіряє, чи має роль потрібний дозвіл.
- **Захист від IDOR.** Для дій зі статтею автор і стан звіряються за базою в тій самій транзакції, що й зміна. Статтю, яку роль не може бачити, сервіс називає незнайденою (404). Якщо бачити можна, а змінювати ні, відповідь 403.
- **Журнал** зберігає відмови 401 і 403, спроби відкрити приховану статтю, перевищення лімітів, підбір старого пароля та зміни ролей. Паролі й токени туди не потрапляють. Застосунок може лише додавати записи, але не змінювати їх.

## Запуск

Потрібен Docker.

1. Скопіюйте `.env.example` у `.env` і заповніть порожні значення. Випадковий рядок можна створити так:

   ~~~bash
   node -p "require('crypto').randomBytes(24).toString('hex')"
   ~~~

2. Запустіть сервіс:

   ~~~bash
   docker compose up -d --build --wait
   ~~~

Сервіс відповідає на http://localhost:3000/health. Під час першого запуску створюється адміністратор з `ADMIN_EMAIL` і `ADMIN_PASSWORD`.

Зупинити: `docker compose down`. З параметром `-v` видаляться і всі дані.

## Тести

~~~bash
docker compose run --build --rm test
~~~

Потрібен заповнений `.env`. Jest виконує 140 тестів на окремій базі, яка зберігається лише в пам'яті:

| Що перевіряється | Тестів |
|---|---|
| Кожна роль з кожною операцією над своєю та чужою статтею, чернеткою й опублікованою | 52 |
| Створення статей, керування користувачами, журнал, список статей для кожної ролі | 20 |
| `authenticate`: прострочений, підроблений, непідписаний токен, маршрути без токена | 17 |
| Обхід прав: зайві поля в запиті, роль у токені, одночасні запити | 9 |
| Записи в журналі | 7 |
| Перевірка даних | 8 |
| Реєстрація, вхід і токени з практичної 3.1 | 27 |

## API

Усі маршрути, крім реєстрації, входу, `refresh`, `logout` і `/health`, потребують заголовка `Authorization: Bearer <access token>`.

| Метод | Шлях | Що робить |
|---|---|---|
| GET | `/articles?page=1` | Статті, які роль може читати, по 20 на сторінку |
| GET | `/articles/:id` | Одна стаття |
| POST | `/articles` | Створює чернетку: `title`, `content` |
| PUT | `/articles/:id` | Замінює `title` і `content` |
| POST | `/articles/:id/publish` | Публікує статтю |
| DELETE | `/articles/:id` | Видаляє статтю |
| GET | `/admin/users` | Список користувачів |
| PATCH | `/admin/users/:id/role` | Змінює роль: `role` |
| GET | `/admin/audit?page=1` | Журнал, по 100 записів на сторінку |
| | `/auth/…` | `register`, `login`, `refresh`, `logout`, `me`, `profile`, `change-password` |

## Приклад

Адміністратор створює чернетку. Читач знає її адресу й пробує відкрити, отримує 404, а адміністратор бачить цю спробу в журналі.

PowerShell:

~~~powershell
$api = "http://localhost:3000"
$json = "application/json"
$conf = Get-Content .env -Raw | ConvertFrom-StringData

$body = @{ email = $conf.ADMIN_EMAIL; password = $conf.ADMIN_PASSWORD } | ConvertTo-Json
$login = Invoke-RestMethod "$api/auth/login" -Method Post -ContentType $json -Body $body
$admin = @{ Authorization = "Bearer $($login.accessToken)" }
$article = Invoke-RestMethod "$api/articles" -Method Post -ContentType $json -Headers $admin -InFile examples/article.json

$user = Invoke-RestMethod "$api/auth/register" -Method Post -ContentType $json -InFile examples/register.json
$login = Invoke-RestMethod "$api/auth/login" -Method Post -ContentType $json -InFile examples/register.json
$reader = @{ Authorization = "Bearer $($login.accessToken)" }

try { Invoke-RestMethod "$api/articles/$($article.id)" -Headers $reader } catch { $_.Exception.Message }
(Invoke-RestMethod "$api/admin/audit" -Headers $admin)[0]
~~~

curl (bash), токени й `ID` візьміть із відповідей:

~~~bash
API=http://localhost:3000
JSON="Content-Type: application/json"

curl -X POST $API/auth/login -H "$JSON" -d '{"email":"admin@example.com","password":"..."}'
ADMIN=...
curl -X POST $API/articles -H "Authorization: Bearer $ADMIN" -H "$JSON" --data-binary @examples/article.json
ID=...

curl -X POST $API/auth/register -H "$JSON" --data-binary @examples/register.json
curl -X POST $API/auth/login -H "$JSON" --data-binary @examples/register.json
READER=...

curl -i $API/articles/$ID -H "Authorization: Bearer $READER"
curl $API/admin/audit -H "Authorization: Bearer $ADMIN"
~~~

## Обмеження

- Автор може редагувати свою статтю й після публікації, без повторної перевірки редактором. Так задано в таблиці викладача.
- Кількість записів у журналі не обмежена, старі треба видаляти вручну від імені адміністратора бази.
- Запис про відмову робиться після відповіді. Якщо сервіс аварійно зупиниться в цю мить, запис може загубитися.
- Сервіс повертає текст статті як JSON. Сайт, який його показуватиме, має екранувати HTML.
- Сервіс доступний лише на цьому комп'ютері й працює без HTTPS.

## Структура

| Шлях | Вміст |
|---|---|
| `src/rbac.ts` | Таблиця дозволів, `authenticate`, `authorize`, перевірка доступу до статті |
| `src/articles.ts` | Маршрути статей |
| `src/audit.ts` | Журнал |
| `src/app.ts` | Реєстрація, вхід, керування користувачами |
| `src/auth.ts`, `src/validation.ts`, `src/db.ts` | Токени й паролі, перевірка даних, база |
| `db/` | Таблиці та права ролі застосунку |
| `tests/` | Тести ролей (`rbac`) і входу (`auth`) |
| `ai-session.md` | Промпти, відповіді ШІ, аудит безпеки та його оцінка |

## Декларація використання ШІ

| Інструмент | Для чого |
|---|---|
| Claude Sonnet 5.6 (дві окремі сесії) | Код ролей, статей і журналу, аудит безпеки |
| Claude Code (агент, модель Opus 5.6) | Тести, перевірка зауважень, виправлення, оформлення документації |

**Промпти:** повністю наведені в [ai-session.md](ai-session.md).

**Що з відповідей увійшло до роботи:** код, конфігурацію й тести створено за допомогою ШІ. Код від ШІ збережено в другому коміті, подальші зміни видно в історії.

**Власна участь:** я обрав варіант роботи й прийняв чотири рішення щодо безпеки: хто призначає роль `author`, що відповідати на запит чужої чернетки, які події записувати в журнал і як захистити його від засмічення. Варіанти з поясненнями підготував Claude Code. Також я запустив сервіс за інструкцією й перевірив, що читач не може відкрити чужу чернетку, а його спроба з'являється в журналі.
