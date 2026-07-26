import os
from auth0_server_python.auth_server.server_client import ServerClient
from dotenv import load_dotenv

load_dotenv()

# Simple in-memory storage for development
# For production, use Redis, PostgreSQL, or other persistent storage
class MemoryStateStore:
    """In-memory state store for session data (development only)"""
    def __init__(self):
        self._data = {}
    
    async def get(self, key, options=None):
        return self._data.get(key)
    
    async def set(self, key, value, options=None):
        self._data[key] = value
    
    async def delete(self, key, options=None):
        self._data.pop(key, None)
    
    async def delete_by_logout_token(self, claims, options=None):
        # For backchannel logout support
        pass

class MemoryTransactionStore:
    """In-memory transaction store for OAuth flows (development only)"""
    def __init__(self):
        self._data = {}
    
    async def get(self, key, options=None):
        return self._data.get(key)
    
    async def set(self, key, value, options=None):
        self._data[key] = value
    
    async def delete(self, key, options=None):
        self._data.pop(key, None)

# Initialize stores
state_store = MemoryStateStore()
transaction_store = MemoryTransactionStore()

# Resolve the redirect URI. Prefer an explicit AUTH0_REDIRECT_URI, otherwise
# derive it from APP_BASE_URL (e.g. http://localhost:3000 -> /callback).
redirect_uri = os.getenv('AUTH0_REDIRECT_URI')
if not redirect_uri:
    base_url = os.getenv('APP_BASE_URL', 'http://localhost:3000').rstrip('/')
    redirect_uri = f'{base_url}/callback'

# Only include an audience if one is configured; an empty audience makes
# Auth0 reject the authorization request.
authorization_params = {'scope': 'openid profile email'}
_audience = os.getenv('AUTH0_AUDIENCE')
if _audience:
    authorization_params['audience'] = _audience

# Build a fresh Auth0 ServerClient per request.
#
# The SDK's underlying async HTTP client is bound to the event loop that is
# active when the client is created. Flask runs each async view in its own
# event loop, so a single module-level client would fail on the second
# request with "Event loop is closed". Creating the client inside each
# request (while reusing the shared in-memory stores, so login/callback
# transaction data survives) keeps everything on the request's own loop.
def auth0():
    return ServerClient(
        domain=os.getenv('AUTH0_DOMAIN'),
        client_id=os.getenv('AUTH0_CLIENT_ID'),
        client_secret=os.getenv('AUTH0_CLIENT_SECRET'),
        secret=os.getenv('AUTH0_SECRET'),
        redirect_uri=redirect_uri,
        state_store=state_store,
        transaction_store=transaction_store,
        authorization_params=authorization_params,
    )