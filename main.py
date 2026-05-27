from fastapi import FastAPI, HTTPException, status, Depends
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, EmailStr, Field
import uuid

app = FastAPI(
    title="QA Test Sandbox API - Authentication & Login",
    description="A secure REST API for a 'Login and User Authentication' system designed specifically as a QA testing environment.",
    version="1.0.0"
)

# --- In-Memory Databases ---
# Pre-loaded Seed Data for QA Testing
# Credentials (for FigJam test cases):
# 1. Active User -> Email: qa.active@example.com | Password: Password123!
# 2. Blocked User -> Email: qa.blocked@example.com | Password: Password123!

users_db = {
    "qa.active@example.com": {
        "nome": "QA Active User",
        "email": "qa.active@example.com",
        "password": "Password123!",
        "status": "active"
    },
    "qa.blocked@example.com": {
        "nome": "QA Blocked User",
        "email": "qa.blocked@example.com",
        "password": "Password123!",
        "status": "blocked"
    }
}

# Stores active sessions mapping a token to a user's email
tokens_db = {}

# Security Scheme for Swagger UI and dependency injection
security = HTTPBearer()

# --- Pydantic Models for Request/Response Validation ---

class RegisterRequest(BaseModel):
    nome: str = Field(..., description="User's full name")
    email: EmailStr = Field(..., description="User's email address")
    password: str = Field(..., min_length=6, description="User's password (min 6 chars)")

class LoginRequest(BaseModel):
    email: EmailStr = Field(..., description="User's email address")
    password: str = Field(..., description="User's password")

class UserProfile(BaseModel):
    nome: str
    email: str
    status: str

class LoginResponse(BaseModel):
    access_token: str
    token_type: str
    user: UserProfile

# --- Helper Dependencies ---

def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security)):
    """
    Validates the bearer token and returns the current user profile.
    If the token is missing, invalid, or the user no longer exists, it raises a 401.
    """
    token = credentials.credentials
    if token not in tokens_db:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Not authenticated or Invalid/Expired token"
        )
    
    email = tokens_db[token]
    user = users_db.get(email)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid/Expired token"
        )
        
    return user

def get_current_token(credentials: HTTPAuthorizationCredentials = Depends(security)):
    """
    Extracts the token from the authorization header.
    Throws 401 if not present.
    """
    return credentials.credentials

# --- Endpoints ---

@app.post("/auth/register", status_code=status.HTTP_201_CREATED)
def register(request: RegisterRequest):
    """
    User Registration Endpoint
    - Validates missing fields, email format (422 Unprocessable Entity)
    - Validates minimum password length of 6 (422 Unprocessable Entity)
    - Validates if email already exists (400 Bad Request)
    """
    # Validation logic: Check if email is already registered
    if request.email in users_db:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Email already registered"
        )
    
    # Store the new user in the in-memory database with an 'active' status
    users_db[request.email] = {
        "nome": request.nome,
        "email": request.email,
        "password": request.password,  # Storing in plain text for QA Sandbox simplicity
        "status": "active"
    }
    
    return {"message": "Account created successfully"}


@app.post("/auth/login", response_model=LoginResponse, status_code=status.HTTP_200_OK)
def login(request: LoginRequest):
    """
    User Authentication Endpoint
    - Checks if email exists and password matches (401 Unauthorized)
    - Checks if account status is active (403 Forbidden)
    - Returns a mock JWT token and user profile on success
    """
    user = users_db.get(request.email)
    
    # Validation logic: Invalid credentials (wrong password or non-existent email)
    if not user or user["password"] != request.password:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials"
        )
    
    # Validation logic: Account is blocked/inactive
    if user["status"] != "active":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is blocked/inactive"
        )
    
    # Generate a mock Bearer token using UUID
    mock_token = f"mock-jwt-{uuid.uuid4().hex}"
    tokens_db[mock_token] = request.email
    
    user_profile = UserProfile(
        nome=user["nome"],
        email=user["email"],
        status=user["status"]
    )
    
    return LoginResponse(
        access_token=mock_token,
        token_type="bearer",
        user=user_profile
    )


@app.get("/auth/me", response_model=UserProfile, status_code=status.HTTP_200_OK)
def get_me(current_user: dict = Depends(get_current_user)):
    """
    Protected Profile Route
    - Requires 'Authorization: Bearer <token>'
    - Returns current user profile details if token is valid (200 OK)
    - Returns error if not authenticated or invalid token (401 Unauthorized)
    """
    return UserProfile(
        nome=current_user["nome"],
        email=current_user["email"],
        status=current_user["status"]
    )


@app.post("/auth/logout", status_code=status.HTTP_200_OK)
def logout(token: str = Depends(get_current_token)):
    """
    Session Termination
    - Requires 'Authorization: Bearer <token>'
    - Invalidates the token by removing it from the active tokens store (200 OK)
    """
    if token in tokens_db:
        del tokens_db[token]
    else:
        # If token is not in DB, it's already invalid or expired
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Not authenticated or Invalid/Expired token"
        )
        
    return {"message": "Successfully logged out and invalidated the mock token"}
