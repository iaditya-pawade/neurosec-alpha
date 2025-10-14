#!/bin/bash
# Vercel build script

echo "🚀 Starting Vercel build process..."

# Install client dependencies and build
echo "📦 Installing client dependencies..."
cd client
npm install

echo "🔨 Building React app..."
npm run build

echo "✅ Build completed successfully!"