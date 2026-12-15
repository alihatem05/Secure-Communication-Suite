from fastapi import APIRouter
from backend.chat.api.controllers import auth_controller, chat_controller

auth_router = APIRouter()
auth_router.include_router(auth_controller.router, prefix="/api/auth", tags=["auth"])

chat_router = APIRouter()
chat_router.include_router(chat_controller.router, prefix="/api", tags=["chat"])
