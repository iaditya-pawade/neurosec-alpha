# 🚀 Vercel Deployment Guide

## Automated Deployment Steps

### 1. **Connect to Vercel**
- Go to [vercel.com](https://vercel.com)
- Sign up/Login with GitHub
- Click "Add New Project"
- Import `Neurosec-Malware-Scanner` repository

### 2. **Project Configuration**
- **Framework Preset:** Other
- **Root Directory:** `./` (keep default)
- **Build Command:** `npm run build`
- **Output Directory:** `client/build`

### 3. **Environment Variables Setup**
Add these in Vercel Dashboard → Settings → Environment Variables:

```
VIRUSTOTAL_API_KEY=your_virustotal_api_key
HYBRID_ANALYSIS_API_KEY=your_hybrid_analysis_api_key  
OTX_API_KEY=your_otx_api_key
MALWAREBAZAAR_API_KEY=your_malwarebazaar_api_key
ANYRUN_API_KEY=your_anyrun_api_key
ABUSEIPDB_API_KEY=2ff370492e9be564a3ec5e27c241e3d2426d02b896995b00b323fcc74471c04d476466b6be8afc08
METADEFENDER_API_KEY=9fb2efecd00914bf724401745dcbac07
NODE_ENV=production
```

### 4. **Deploy**
- Click "Deploy"
- Wait for build completion
- Your app will be live at: `https://your-project-name.vercel.app`

## Manual Deployment (Alternative)

```bash
# Install Vercel CLI
npm install -g vercel

# Login to Vercel
vercel login

# Deploy from project directory
cd "c:\Exponent Programs\Final Year Project\mern-malware-checker"
vercel

# Follow prompts:
# Set up and deploy? Yes
# Which scope? Your account
# Link to existing project? No
# What's your project's name? neurosec-malware-scanner
# In which directory is your code located? ./
```

## 🔧 Configuration Files Created:
- ✅ `vercel.json` - Vercel deployment configuration
- ✅ `package.json` - Root package.json with build scripts
- ✅ `build.sh` - Build script for deployment
- ✅ Updated `server/server.js` - Serverless compatibility

## 🌐 Expected Live URLs:
- **Frontend:** `https://neurosec-malware-scanner.vercel.app`
- **API Endpoints:** `https://neurosec-malware-scanner.vercel.app/api/*`

## 📝 Notes:
- All API keys will be loaded from Vercel environment variables
- The multi-engine scanner will work exactly the same as local development
- Static files are served from the React build
- API routes are handled by serverless functions

## 🎯 Ready for Deployment!
Your project is now configured for Vercel deployment with full-stack support.