from fastapi import APIRouter
from backend.chat.api.controllers.chat_controller import router as chat_router

router = APIRouter()
router.include_router(chat_router, tags=["chat"])