#!/bin/bash

# Deploy to Cloud Run - policybotv007
gcloud run deploy policybotv007 \
  --source . \
  --platform managed \
  --region us-east4 \
  --project bat-bigquery \
  --allow-unauthenticated \
  --port 8080 \
  --memory 2Gi \
  --cpu 2 \
  --timeout 3600 \
  --concurrency 80 \
  --max-instances 10