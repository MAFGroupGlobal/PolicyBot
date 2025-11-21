#!/bin/bash

echo "🚀 Deploying MAF Policy Bot to Google Cloud..."

# Set project
gcloud config set project bat-bigquery

# Deploy to App Engine
gcloud app deploy app.yaml --quiet

echo "✅ Deployment complete!"
echo "🌐 Your app is live at: https://bat-bigquery.uc.r.appspot.com"