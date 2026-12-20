# فحش‌کده لیمو 🍋 — نسخه آماده Railway

این بسته شامل نسخه نهایی برنامه، دو دکمه تلگرام و فایل‌های لازم برای نصب وابستگی‌ها و اجرای برنامه روی Railway است.

## محتویات

- `foshkade.py` — برنامه اصلی Flask (هدف WSGI: `foshkade:app`)
- `requirements.txt` — وابستگی‌های Python و Gunicorn
- `railpack.json` — تنظیم صریح start command برای Railpack
- `Procfile` — راه‌انداز سازگار به‌عنوان fallback
- `main.py` — ورودی جایگزین برای اجرای محلی و auto-detection
- `.python-version` — نسخه Python پیشنهادی

## انتشار روی Railway

1. ZIP را استخراج کن. فایل‌های داخل پوشه باید مستقیماً در ریشه پروژه باشند؛ یعنی `foshkade.py` و `requirements.txt` کنار هم باشند، نه داخل یک پوشه تو در تو.
2. کل محتویات استخراج‌شده را به یک GitHub repository بفرست یا از پوشه استخراج‌شده با Railway CLI دستور `railway up` را اجرا کن.
3. در Railway وارد سرویس شو و از بخش **Variables** این متغیرها را تنظیم کن:

   - `SECRET_KEY` = یک مقدار تصادفی و ثابت (برای نمونه خروجی `python -c "import secrets; print(secrets.token_hex(32))"`)
   - `DATABASE_PATH` = `/data/foshkade.db`

4. از بخش **Volumes** یک Volume بساز و آن را روی مسیر `/data` mount کن. این کار باعث می‌شود پیام‌ها و کده‌ها پس از redeploy از بین نروند.
5. تنظیمات start command از `railpack.json` خوانده می‌شود و برنامه با Gunicorn اجرا خواهد شد. مسیر health check در برنامه `/health` است.
6. بعد از deploy، آدرس عمومی Railway را باز کن و برای بررسی سلامت این مسیر را هم تست کن: `/health`.

> نکته: فایل SQLite در فضای موقت کانتینر بدون Volume دائمی نیست. حتماً Volume را روی `/data` mount و `DATABASE_PATH=/data/foshkade.db` تنظیم کن.

## اجرای محلی

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
python main.py
```

صفحه اصلی: `http://127.0.0.1:5000`

## لینک‌های تلگرام

- https://t.me/sadaf_star
- https://t.me/the_easy
