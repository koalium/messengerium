# messengerium

Messengerium is a PHP-based messenger backend with a lightweight HTML console, PWA dashboard, and PyQt5 desktop client.

## Quick start

1. Create the database and tables.

```bash
mysql -u root -p < dbi.sql
```

2. Start a local PHP server from the repo root.

```bash
php -S 0.0.0.0:8000
```

3. Open the web console:

```
http://localhost:8000/public/index.html
```

4. Open the PWA messenger UI:

```
http://localhost:8000/public/messenger.html
```

The default users (with their passwords) are:

- `user` / `54322`
- `admin` / `654321`
- `aloo` / `123`
- `mona` / `321`

## Desktop client

Install PyQt5 and run the single-file client:

```bash
python client/messenger_pyqt5.py
```
