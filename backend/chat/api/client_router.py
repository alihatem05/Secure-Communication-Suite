from fastapi import APIRouter
from backend.chat.api.controllers.client_controller import router as client_router

router = APIRouter()
router.include_router(client_router, prefix="/api", tags=["client"])
