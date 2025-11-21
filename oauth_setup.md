# OAuth Setup Guide

## 1. Get Google OAuth Credentials

### Step 1: Go to Google Cloud Console
- Visit: https://console.cloud.google.com/
- Select your project: `bat-bigquery`

### Step 2: Enable APIs
- Go to "APIs & Services" > "Library"
- Enable: "Google+ API" or "People API"

### Step 3: Create OAuth Credentials
- Go to "APIs & Services" > "Credentials"
- Click "Create Credentials" > "OAuth 2.0 Client IDs"
- Application type: "Web application"
- Name: "MAF Policy Agent"
- Authorized JavaScript origins: 
  - `http://localhost:8085` (for testing)
  - `https://your-domain.com` (for production)
- Authorized redirect URIs:
  - `http://localhost:8085` (for testing)

### Step 4: Add to .env file
```
GOOGLE_CLIENT_ID=your-client-id.apps.googleusercontent.com
GOOGLE_CLIENT_SECRET=your-client-secret
```

## 2. Add Authorized Users

Edit the `authorized_users` list in `test_oauth.py`:

```python
authorized_users = [
    'sravanibogadi@gmail.com',
    'admin@maf.com',
    'your-email@domain.com',
    # Add more authorized emails here
]
```

## 3. Test Authentication

1. Run: `python test_oauth.py`
2. Visit: `http://localhost:8085`
3. Click "Sign in with Google"
4. Test with authorized/unauthorized emails

## 4. How It Works

### Authentication Flow:
1. **User clicks Google Sign-In** → Gets OAuth token
2. **Token sent to server** → Verified with Google
3. **Email extracted** → Checked against IAM users list
4. **If authorized** → Session created, access granted
5. **If not authorized** → Access denied with error message

### Security Features:
- ✅ **Real OAuth verification** with Google
- ✅ **IAM user checking** against authorized list
- ✅ **Session management** with Flask sessions
- ✅ **Token validation** prevents fake logins
- ✅ **Error handling** for unauthorized users

## 5. Production Deployment

For Cloud Run deployment:
- Update authorized origins to your domain
- Use environment variables for credentials
- Consider using Google Cloud IAM API for dynamic user checking