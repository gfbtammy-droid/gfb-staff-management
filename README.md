# GFB Staff Performance

Web app for GFB Food Sdn Bhd staff performance records, replacing the Excel files:

- **Annual appraisal**: 16 criteria in 4 Key Results Areas, scored 1 to 4. HOD 80% + self 20%, rating band, PIP, next-year targets, printable form.
- **Monthly scorecards** (Production, Warehouse, QC): compliance gate, team KPIs, behaviour, attendance factor and incentive (RM).
- **CAPA log**, **Trend**, **Staff list**, **Settings**, **Users**, **Audit trail**.

## How it is built
- `index.html` is the whole app. `calc.js` holds the scoring maths, which is the same as the Excel formulas. `config.js` holds the Supabase URL and the publishable key only.
- Data lives in the Supabase project `gfb-staff-performance` (Singapore). Every table has row level security, and all saves go through checked database functions (`sql/setup.sql`).
- Roles: **Admin** (HR, approves, changes settings), **HOD** (own departments only, cannot approve), **Viewer** (read only), **Pending** (no access). The account tammyng@gfbfood.com becomes Admin automatically; every other new account starts as Pending until an Admin sets its role.
- No staff data is stored in this repository.

## Add a user
Supabase dashboard > Authentication > Users > Add user > Create new user. Enter the email and password and tick Auto Confirm User. Then in the app: Users > set the role and department(s) > Save.
