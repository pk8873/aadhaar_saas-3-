# Aadhaar Service Center Management SaaS

Production-ready Flask SaaS covering Customer Portal, Operator Panel, Admin Super Panel, Multi-Branch, CRM, Appointments, Documents, Revenue, Analytics, Notifications, Tickets, and Activity Logs.

## 🚀 One-Click Deploy on Render

1. Create new GitHub repo and push this folder.
2. Go to https://render.com → **New +** → **Blueprint**
3. Connect the repo. Render auto-detects `render.yaml` and creates the web service.
4. Click **Apply**. The included PostgreSQL `DATABASE_URL` is already set.
5. Open the URL. Login as **admin / admin123** (change immediately).

Or manual: New Web Service → Build `pip install -r requirements.txt` → Start `gunicorn app:app --bind 0.0.0.0:$PORT`. Add env vars `DATABASE_URL` and `SECRET_KEY`.

## 🖥 Install as Desktop / Mobile App
The site is a **PWA**. Open it in Chrome/Edge → click the **install icon** in the address bar → "Install Aadhaar Service Center". It works as a standalone desktop or mobile app.

## 🔑 Default Credentials
- Super Admin: `admin` / `admin123`

## 👥 Roles
- **super_admin** — full access, can view/reset operator passwords
- **branch_admin** — branch-level admin
- **operator** — handles application queue
- **customer** — applies & tracks

## ⚙ Features
✅ Customer Portal (register, login, apply, upload docs, book appointment, download receipt PDF, tickets, notifications)  
✅ Operator Panel (queue, verify/approve/reject/complete, notes, acknowledgment)  
✅ Admin Super Panel (operators with **visible passwords as requested**, branches, customers, applications, revenue, expenses, analytics, logs, tickets)  
✅ Multi-Branch Management  
✅ Revenue & Expense Tracking  
✅ Chart.js Analytics  
✅ Internal Notification Center (WhatsApp-style)  
✅ Activity Logging  
✅ PWA Installable  
✅ Global Error Popup (site never crashes — shows alert and stays running)  
✅ Bcrypt password hashing + role-based access

## ⚠ Security Note
By explicit owner request, the admin operators page displays operator plaintext passwords (`password_plain` column). Passwords are **also** bcrypt-hashed for actual authentication. Standard security practice is to never store plaintext — use "Reset Password" instead.

## 🗄 Run Locally
```bash
pip install -r requirements.txt
export DATABASE_URL="..."  # or use the bundled one
python app.py
```
Visit http://localhost:5000

## 📦 Tech Stack
Flask • SQLAlchemy • Flask-Login • bcrypt • PostgreSQL • Tailwind CDN • Chart.js • ReportLab • Gunicorn
