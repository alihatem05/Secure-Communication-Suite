from pydantic import BaseModel, Field

class LoginRequest(BaseModel):
    username: str = Field(max_length=64)
    password: str = Field(max_length=256)

class TokenResponse(BaseModel):
    access_token: str
    token_type: str
    username: str
    display_name: str
