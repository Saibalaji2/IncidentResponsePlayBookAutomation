# server/main.py
import os
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from dotenv import load_dotenv
from pathlib import Path

# load .env from server folder
env_path = Path(__file__).parent / '.env'
if env_path.exists():
    load_dotenv(env_path)

app = FastAPI(title='SOAR Central Server (POC)')

# Allow CORS for dev (adjust in production)
app.add_middleware(
    CORSMiddleware,
    allow_origins=['*'],
    allow_credentials=True,
    allow_methods=['*'],
    allow_headers=['*'],
)

# Package-qualified imports
from server.routers import alerts, commands, reports, approve  # noqa: E402

app.include_router(alerts.router, prefix='')
app.include_router(commands.router, prefix='')
app.include_router(reports.router, prefix='')
app.include_router(approve.router, prefix='')

@app.get('/')
async def root():
    return {'status': 'ok', 'message': 'SOAR central server running'}
