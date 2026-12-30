# VBZzz ANGKOR — Render.com Deployment Package

## របៀប Deploy ឡើង Render.com
1. Upload folder នេះទាំងមូលទៅកាន់ **GitHub Repository** ថ្មីរបស់អ្នក។
2. ចូលទៅ **https://render.com** → ចុច **New +** → **Web Service** (ឬ **Blueprint** ដើម្បីអាន `render.yaml` ស្វ័យប្រវត្តិ) → ភ្ជាប់ GitHub Repo របស់អ្នក។
3. ក្នុង **Environment Variables** នៅលើ Render ដាក់តម្លៃទាំងនេះ៖
   - `BOT_TOKEN` = **Token ថ្មី** របស់ `@VBZzzHostbot` (បន្ទាប់ពី `/revoke` Token ចាស់ក្នុង `@BotFather`)
   - `SESSION_SECRET` = អក្សរសម្ងាត់វែងៗចៃដន្យ (Render អាចបង្កើតឱ្យស្វ័យប្រវត្តិ)
   - `TELEGRAM_BOT_USERNAME` = `VBZzzHostbot`
4. ក្រោយ Deploy ជោគជ័យ Render នឹងផ្ដល់ HTTPS URL (ឧ. `https://vbzzz-angkor.onrender.com`)។
5. ចូល **@BotFather** → `/setdomain` → ជ្រើស `@VBZzzHostbot` → ដាក់ Domain `vbzzz-angkor.onrender.com` (គ្មាន `https://`)។

## ចំណាំសំខាន់
- Backend នេះផ្ទៀងផ្ទាត់ **Telegram Login** (`HMAC-SHA256`) និងរក្សា `BOT_TOKEN` ដោយសុវត្ថិភាពលើ Server។
- ដើម្បីឱ្យភ្ញៀវ Upload និងរត់កូដ Python/Node.js/Bun/Java **24/7 ពិតប្រាកដ** សូមភ្ជាប់ API Backend នេះទៅ **VPS (Ubuntu)** ដែលដំឡើង **Pterodactyl Panel + Wings**។
