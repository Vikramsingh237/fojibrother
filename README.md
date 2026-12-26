# Table & Thyme — Restaurant Desk

A restaurant operations dashboard for tracking guest orders and bills, menu availability, team shifts, food-quality checks, and guest feedback.

## Run it

Open `index.html` in a modern browser. No installation or build step is required.

Opening the app directly or using its GitHub Pages copy runs the single-device demo, which saves data in that browser's local storage. The Render deployment uses PostgreSQL-backed shared records and a manager sign-in.

## Deploy the full app on Render

1. Connect this repository to Render and deploy it as a Blueprint using `render.yaml`.
2. Render provisions the web service and PostgreSQL database. The Blueprint generates a secure session secret.
3. Open the Render service URL and create the first manager account. Use a unique password with at least 12 characters.
4. Sign in to manage shared restaurant records. The signed-in manager session expires after eight hours.

The Render service serves the app and API from one origin. The GitHub Pages copy is a separate, local-storage demo; it does not connect to the Render database. Do not enter real guest or staff data in the Pages demo.

## Included

- Overview of paid bills, active orders, guest ratings, staff on shift, and daily checks
- Create guest bills with item, quantity, total, and order status
- Add menu items and pause or resume availability
- Keep staff role and shift records
- Log food-quality checks and follow-up notes
- Record guest feedback and mark it as responded
- Search and filter bills
- Responsive layout for desktop and mobile
- Persistent PostgreSQL storage, manager sign-in, and stale-write detection on Render

This version records bills and payment status; it does not process card payments. It currently provides the initial manager account only; staff login invitations and role-based permissions are not included.
