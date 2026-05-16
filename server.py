from dotenv import load_dotenv
from pathlib import Path
ROOT_DIR = Path(__file__).parent
load_dotenv(ROOT_DIR / '.env')

import os
import uuid
import logging
import bcrypt
import jwt
from datetime import datetime, timezone, timedelta
from typing import List, Optional

from fastapi import FastAPI, APIRouter, HTTPException, Depends, Request
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from starlette.middleware.cors import CORSMiddleware
from motor.motor_asyncio import AsyncIOMotorClient
from pydantic import BaseModel, Field, EmailStr

# ============================
# Logging
# ============================
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

# ============================
# DB
# ============================
mongo_url = os.environ['MONGO_URL']
client = AsyncIOMotorClient(mongo_url)
db = client[os.environ['DB_NAME']]

# ============================
# App
# ============================
app = FastAPI(title="Plaza Pretoria API")
api_router = APIRouter(prefix="/api")
security = HTTPBearer(auto_error=False)

JWT_ALGORITHM = "HS256"
JWT_EXPIRY_DAYS = 7

# ============================
# Helpers
# ============================
def hash_password(password: str) -> str:
    salt = bcrypt.gensalt()
    return bcrypt.hashpw(password.encode("utf-8"), salt).decode("utf-8")


def verify_password(plain: str, hashed: str) -> bool:
    try:
        return bcrypt.checkpw(plain.encode("utf-8"), hashed.encode("utf-8"))
    except Exception:
        return False


def get_jwt_secret() -> str:
    return os.environ["JWT_SECRET"]


def create_access_token(user_id: str, email: str) -> str:
    payload = {
        "sub": user_id,
        "email": email,
        "exp": datetime.now(timezone.utc) + timedelta(days=JWT_EXPIRY_DAYS),
        "type": "access",
    }
    return jwt.encode(payload, get_jwt_secret(), algorithm=JWT_ALGORITHM)


async def get_current_user(credentials: Optional[HTTPAuthorizationCredentials] = Depends(security)) -> dict:
    if not credentials or not credentials.credentials:
        raise HTTPException(status_code=401, detail="Non autenticato")
    token = credentials.credentials
    try:
        payload = jwt.decode(token, get_jwt_secret(), algorithms=[JWT_ALGORITHM])
        if payload.get("type") != "access":
            raise HTTPException(status_code=401, detail="Tipo di token non valido")
        user = await db.users.find_one({"id": payload["sub"]}, {"_id": 0, "password_hash": 0})
        if not user:
            raise HTTPException(status_code=401, detail="Utente non trovato")
        return user
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token scaduto")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Token non valido")


# ============================
# Models
# ============================
class LoginRequest(BaseModel):
    email: EmailStr
    password: str


class MenuItem(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    name: str
    description: str = ""
    price: float
    category: str  # antipasti | pizze | primi | secondi | dolci | bevande
    image_url: Optional[str] = None
    available: bool = True
    order: int = 0


class MenuItemCreate(BaseModel):
    name: str
    description: str = ""
    price: float
    category: str
    image_url: Optional[str] = None
    available: bool = True
    order: int = 0


class GalleryImage(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    url: str
    caption: str = ""
    order: int = 0


class GalleryImageCreate(BaseModel):
    url: str
    caption: str = ""
    order: int = 0


class RestaurantInfo(BaseModel):
    name: str = "Plaza Pretoria"
    tagline: str = "Cucina Siciliana — Pizzeria"
    about: str = ""
    address: str = ""
    phone: str = ""
    email: str = ""
    hours: str = ""
    map_url: str = ""
    tripadvisor_url: str = ""
    google_url: str = ""
    instagram_url: str = ""
    facebook_url: str = ""


class ContactMessage(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    name: str
    email: EmailStr
    phone: Optional[str] = ""
    message: str
    date_preference: Optional[str] = ""
    guests: Optional[int] = 0
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    read: bool = False


class ContactMessageCreate(BaseModel):
    name: str
    email: EmailStr
    phone: Optional[str] = ""
    message: str
    date_preference: Optional[str] = ""
    guests: Optional[int] = 0


# ============================
# Auth Endpoints
# ============================
@api_router.post("/auth/login")
async def login(payload: LoginRequest):
    email = payload.email.lower().strip()
    user = await db.users.find_one({"email": email})
    if not user or not verify_password(payload.password, user.get("password_hash", "")):
        raise HTTPException(status_code=401, detail="Email o password non corretti")
    token = create_access_token(user["id"], user["email"])
    return {
        "token": token,
        "user": {"id": user["id"], "email": user["email"], "name": user.get("name", "Admin"), "role": user.get("role", "admin")},
    }


@api_router.get("/auth/me")
async def me(user: dict = Depends(get_current_user)):
    return user


# ============================
# Public Endpoints
# ============================
@api_router.get("/info", response_model=RestaurantInfo)
async def get_info():
    info = await db.info.find_one({"id": "default"}, {"_id": 0, "id": 0})
    if not info:
        return RestaurantInfo()
    return RestaurantInfo(**info)


@api_router.get("/menu", response_model=List[MenuItem])
async def get_menu():
    items = await db.menu.find({}, {"_id": 0}).sort([("category", 1), ("order", 1)]).to_list(1000)
    return items


@api_router.get("/gallery", response_model=List[GalleryImage])
async def get_gallery():
    items = await db.gallery.find({}, {"_id": 0}).sort([("order", 1)]).to_list(500)
    return items


@api_router.post("/messages", response_model=ContactMessage)
async def submit_message(payload: ContactMessageCreate):
    msg = ContactMessage(**payload.model_dump())
    await db.messages.insert_one(msg.model_dump())
    return msg


# ============================
# Admin Endpoints
# ============================
@api_router.put("/info", response_model=RestaurantInfo)
async def update_info(payload: RestaurantInfo, user: dict = Depends(get_current_user)):
    data = payload.model_dump()
    data["id"] = "default"
    await db.info.update_one({"id": "default"}, {"$set": data}, upsert=True)
    data.pop("id", None)
    return RestaurantInfo(**data)


@api_router.post("/menu", response_model=MenuItem)
async def create_menu_item(payload: MenuItemCreate, user: dict = Depends(get_current_user)):
    item = MenuItem(**payload.model_dump())
    await db.menu.insert_one(item.model_dump())
    return item


@api_router.put("/menu/{item_id}", response_model=MenuItem)
async def update_menu_item(item_id: str, payload: MenuItemCreate, user: dict = Depends(get_current_user)):
    existing = await db.menu.find_one({"id": item_id}, {"_id": 0})
    if not existing:
        raise HTTPException(status_code=404, detail="Voce non trovata")
    updated = {**existing, **payload.model_dump()}
    await db.menu.update_one({"id": item_id}, {"$set": updated})
    return MenuItem(**updated)


@api_router.delete("/menu/{item_id}")
async def delete_menu_item(item_id: str, user: dict = Depends(get_current_user)):
    res = await db.menu.delete_one({"id": item_id})
    if res.deleted_count == 0:
        raise HTTPException(status_code=404, detail="Voce non trovata")
    return {"success": True}


@api_router.post("/gallery", response_model=GalleryImage)
async def create_gallery_image(payload: GalleryImageCreate, user: dict = Depends(get_current_user)):
    img = GalleryImage(**payload.model_dump())
    await db.gallery.insert_one(img.model_dump())
    return img


@api_router.delete("/gallery/{img_id}")
async def delete_gallery_image(img_id: str, user: dict = Depends(get_current_user)):
    res = await db.gallery.delete_one({"id": img_id})
    if res.deleted_count == 0:
        raise HTTPException(status_code=404, detail="Immagine non trovata")
    return {"success": True}


@api_router.get("/messages", response_model=List[ContactMessage])
async def get_messages(user: dict = Depends(get_current_user)):
    items = await db.messages.find({}, {"_id": 0}).sort([("created_at", -1)]).to_list(1000)
    return items


@api_router.patch("/messages/{msg_id}/read")
async def mark_read(msg_id: str, user: dict = Depends(get_current_user)):
    await db.messages.update_one({"id": msg_id}, {"$set": {"read": True}})
    return {"success": True}


@api_router.delete("/messages/{msg_id}")
async def delete_message(msg_id: str, user: dict = Depends(get_current_user)):
    res = await db.messages.delete_one({"id": msg_id})
    if res.deleted_count == 0:
        raise HTTPException(status_code=404, detail="Messaggio non trovato")
    return {"success": True}


# ============================
# Startup: seed admin + defaults
# ============================
async def seed_admin():
    admin_email = os.environ.get("ADMIN_EMAIL", "admin@plazapretoria.it").lower().strip()
    admin_password = os.environ.get("ADMIN_PASSWORD", "PlazaPretoria2025!")
    existing = await db.users.find_one({"email": admin_email})
    if existing is None:
        await db.users.insert_one({
            "id": str(uuid.uuid4()),
            "email": admin_email,
            "password_hash": hash_password(admin_password),
            "name": "Admin",
            "role": "admin",
            "created_at": datetime.now(timezone.utc).isoformat(),
        })
        logger.info(f"Admin seeded: {admin_email}")
    elif not verify_password(admin_password, existing.get("password_hash", "")):
        await db.users.update_one(
            {"email": admin_email},
            {"$set": {"password_hash": hash_password(admin_password)}},
        )
        logger.info(f"Admin password updated: {admin_email}")


async def seed_defaults():
    # Reseed marker — bump version to force reseed of menu/gallery/info defaults
    SEED_VERSION = 4
    marker = await db.meta.find_one({"id": "seed"})
    needs_reseed = (marker is None) or (marker.get("version", 0) < SEED_VERSION)

    if needs_reseed:
        await db.menu.delete_many({})
        await db.gallery.delete_many({})
        await db.info.delete_many({})

    # Restaurant info
    if not await db.info.find_one({"id": "default"}):
        await db.info.insert_one({
            "id": "default",
            "name": "Plaza Pretoria",
            "tagline": "Ristorante & Pizzeria — nel cuore di Palermo",
            "about": "A due passi dalla storica Fontana Pretoria, Plaza Pretoria è ristorante e pizzeria nel cuore di Palermo. Una cucina che racconta la Sicilia tra mare e terra, accompagnata da pizze artigianali, dolci della tradizione e una selezione di vini in costante evoluzione. Una sosta autentica per pranzi, cene e occasioni speciali.",
            "address": "Via Vittorio Emanuele 298, 90133 Palermo (PA)",
            "phone": "+39 392 180 4879",
            "email": "info@plazapretoria.it",
            "hours": "Aperti tutti i giorni · 12:00 – 15:30 · 18:30 – 23:00 · Sabato e Domenica fino alle 24:00 · Martedì chiuso",
            "map_url": "https://www.google.com/maps?q=Via+Vittorio+Emanuele+298,+Palermo&output=embed",
            "tripadvisor_url": "https://www.tripadvisor.com/Restaurant_Review-g187890-d13738046-Reviews-Plaza_Pretoria-Palermo_Province_of_Palermo_Sicily.html",
            "google_url": "https://www.google.com/maps/place/Plaza+Pretoria,+Via+Vittorio+Emanuele,+298,+Palermo+PA",
            "instagram_url": "",
            "facebook_url": "",
        })

    # Menu (CSV import — Plaza Pretoria 2026)
    if await db.menu.count_documents({}) == 0:
        defaults = [
            ("Tortino di Melanzane e Pomodoro", "Mozzarella profumata al basilico", 9.0, "antipasti", 2),
            ("Arancine di Patate e Scamorza", "Aromatizzate all'arancia (2 pezzi)", 8.0, "antipasti", 3),
            ("Zuppa di Cozze", "Con crostini di pane", 11.0, "antipasti", 4),
            ("Polpette di Gambero", "Agli agrumi di Sicilia con cipolla rossa di Tropea (5 pezzi)", 13.0, "antipasti", 5),
            ("Polpo Arrosto", "Profumato al lime", 14.0, "antipasti", 6),
            ("Cupoletta di Salmone Affumicato", "E bufala con verdure croccanti", 15.0, "antipasti", 7),
            # Insalate
            ("Crudaiola", "", 10.0, "insalate", 1),
            ("Thai", "", 10.0, "insalate", 2),
            ("Cesar Salad", "", 12.0, "insalate", 3),
            ("La Salmone", "", 12.0, "insalate", 4),
            # Primi
            ("Gnocchi fatti in casa alla Genovese", "", 10.0, "primi", 1),
            ("Rigatoni alla Bolognese", "", 10.0, "primi", 2),
            ("Rigatoni alla Norma", "", 10.0, "primi", 3),
            ("Spaghettone alla Scapece", "", 10.0, "primi", 4),
            ("Spaghettoni alla Carbonara", "", 12.0, "primi", 5),
            ("Spaghetti alla Tarantina", "", 13.0, "primi", 6),
            ("Tagliatelle Plaza", "Specialità della casa", 14.0, "primi", 7),
            ("Caserecce Mediterranea", "", 14.0, "primi", 8),
            ("Caserecce alla Lido", "", 14.0, "primi", 9),
            ("Farfalle al Salmone", "", 14.0, "primi", 10),
            ("Spaghetti Zucchinette e Gamberi", "", 14.0, "primi", 11),
            ("Busiate al Ragù di Polpo", "", 14.0, "primi", 12),
            ("Risotto ai Profumi Siciliani", "", 15.0, "primi", 13),
            ("Spaghetti allo Scoglio", "", 16.0, "primi", 14),
            # Secondi di Pesce
            ("Ombrina Scottata ai Ferri", "Con crema di patate allo zafferano", 13.0, "secondi-pesce", 1),
            ("Pesce Spada alla Messinese", "", 14.0, "secondi-pesce", 2),
            ("Calamaro Ripieno dello Chef", "", 16.0, "secondi-pesce", 3),
            ("Gamberi al Panko", "4 pezzi", 17.0, "secondi-pesce", 4),
            ("Frittura Mista", "", 18.0, "secondi-pesce", 5),
            ("Pesce del Giorno", "Con contorno a scelta — disponibilità a chiedere", 19.0, "secondi-pesce", 6),
            # Secondi di Carne
            ("Bistecca ai Ferri", "Porzione 200 gr", 12.0, "secondi-carne", 1),
            ("Scaloppine al Limone", "", 12.0, "secondi-carne", 2),
            ("Arrosto alla Palermitana", "", 12.0, "secondi-carne", 3),
            ("Involtini di Bacon e Salsiccia", "Con salsa sfincione", 14.0, "secondi-carne", 4),
            ("Filetto di Maiale in Crosta di Pistacchio", "Riduzione al vino bianco", 16.0, "secondi-carne", 5),
            ("Filetto al Pepe Verde", "Porzione 250 gr", 18.0, "secondi-carne", 6),
            ("Tagliata di Vitello", "Porzione 250 gr", 18.0, "secondi-carne", 7),
            # Hamburger
            ("Hamburger Classico", "Manzo, cheddar, insalata, pomodoro", 12.0, "hamburger", 1),
            ("Hamburger Plaza", "Manzo, bacon, scamorza, cipolla caramellata", 13.0, "hamburger", 2),
            # Contorni
            ("Patatine Fritte", "", 5.0, "contorni", 1),
            ("Insalata Verde", "", 5.0, "contorni", 2),
            ("Patate al Forno", "", 6.0, "contorni", 3),
            ("Verdure Grigliate", "", 7.0, "contorni", 4),
            # Pizze Tradizionali
            ("Margherita", "Pomodoro, fiordilatte, basilico", 9.0, "pizze-rosse", 1),
            ("Marinara", "Pomodoro, aglio, origano", 9.0, "pizze-rosse", 2),
            ("Napoli", "Pomodoro, fiordilatte, acciughe, capperi", 10.0, "pizze-rosse", 3),
            ("Romana", "Pomodoro, fiordilatte, acciughe, origano", 12.0, "pizze-rosse", 4),
            ("Calzone", "Ripieno della casa", 12.0, "pizze-rosse", 5),
            ("Patatosa", "Pomodoro, fiordilatte, patate, rosmarino", 12.0, "pizze-rosse", 6),
            ("4 Gusti", "Pomodoro, fiordilatte, prosciutto, funghi, carciofi, olive", 12.0, "pizze-rosse", 7),
            ("Vegana", "Pomodoro, verdure di stagione, EVO", 12.0, "pizze-rosse", 8),
            ("Norma", "Pomodoro, melanzane fritte, ricotta salata", 12.0, "pizze-rosse", 9),
            ("Siciliana", "Pomodoro, acciughe, capperi, olive", 12.0, "pizze-rosse", 10),
            ("BBQ", "Pomodoro, fiordilatte, salsiccia, salsa BBQ", 12.0, "pizze-rosse", 11),
            ("Diavola", "Pomodoro, fiordilatte, salame piccante", 13.0, "pizze-rosse", 12),
            ("4 Formaggi", "Pomodoro, fiordilatte, gorgonzola, scamorza, parmigiano", 13.0, "pizze-rosse", 13),
            ("Friarielli", "Pomodoro, fiordilatte, friarielli, salsiccia", 13.0, "pizze-rosse", 14),
            ("Tonnara", "Pomodoro, tonno, cipolla rossa, olive", 13.0, "pizze-rosse", 15),
            ("Capricciosa", "Pomodoro, fiordilatte, prosciutto, funghi, carciofi, uovo", 14.0, "pizze-rosse", 16),
            ("Salsicciata", "Pomodoro, fiordilatte, salsiccia di suino", 15.0, "pizze-rosse", 17),
            ("San Daniele", "Pomodoro, fiordilatte, prosciutto crudo San Daniele", 15.0, "pizze-rosse", 18),
            # Pizze Bianche
            ("Fagotto", "Pizza ripiena con farcitura della casa", 12.0, "pizze-bianche", 1),
            ("Bufala", "Fiordilatte, mozzarella di bufala DOP, basilico", 13.0, "pizze-bianche", 2),
            ("Bresaola", "Fiordilatte, bresaola, rucola, scaglie di grana", 14.0, "pizze-bianche", 3),
            ("Schiacciata Giak", "Schiacciata gourmet, salumi e formaggi", 14.0, "pizze-bianche", 4),
            ("Pretoria", "Fiordilatte, mortadella, pesto di pistacchio, granella — la nostra signature", 16.0, "pizze-bianche", 5),
            ("Cattedrale", "Fiordilatte, prosciutto crudo, burrata, pomodorini confit", 16.0, "pizze-bianche", 6),
            ("Mortazza", "Fiordilatte, mortadella IGP, crema di pistacchio", 16.0, "pizze-bianche", 7),
            # Dessert
            ("Cannolo Siciliano", "Ricotta di pecora, gocce di cioccolato", 6.0, "dessert", 1),
            ("Tiramisù al Bicchiere", "", 6.0, "dessert", 2),
            ("Panna Cotta", "Coulis di frutti di bosco", 6.0, "dessert", 3),
            ("Cheesecake", "", 7.0, "dessert", 4),
            ("Parfait di Mandorle", "", 7.0, "dessert", 5),
            # Vini
            ("L'Usu Inzolia", "Bianco siciliano — bottiglia", 20.0, "vini", 1),
            ("L'Usu Frappato", "Rosato siciliano — bottiglia", 20.0, "vini", 2),
            ("L'Usu Nero d'Avola", "Rosso siciliano — bottiglia", 20.0, "vini", 3),
            ("Chamant Chardonnay Inzolia", "Bianco — bottiglia", 22.0, "vini", 4),
            ("Chamant Nero d'Avola", "Rosso — bottiglia", 24.0, "vini", 5),
            ("Ciuco Zibibbo", "Bianco aromatico — bottiglia", 24.0, "vini", 6),
            ("Sbriu Bianco Frizzante", "Bottiglia", 25.0, "vini", 7),
            ("Sbriu Rosato Frizzante", "Bottiglia", 25.0, "vini", 8),
            ("Grillo", "Bianco — bottiglia", 25.0, "vini", 9),
            ("Chardonnay", "Bianco — bottiglia", 25.0, "vini", 10),
            ("Catarratto", "Bianco — bottiglia", 25.0, "vini", 11),
            ("Müller Thurgau", "Bianco — bottiglia", 25.0, "vini", 12),
            ("Nero d'Avola", "Rosso — bottiglia", 28.0, "vini", 13),
            ("Syrah", "Rosso — bottiglia", 28.0, "vini", 14),
            ("Merlot", "Rosso — bottiglia", 28.0, "vini", 15),
            ("Quarter", "Rosso — bottiglia", 35.0, "vini", 16),
            ("Capitolo Uno Nero d'Avola", "Bottiglia", 40.0, "vini", 17),
            ("Nonè Petit Verdot & Cabernet Sauvignon", "Bottiglia", 42.0, "vini", 18),
            ("Cori Passito di Moscato Grillo", "Vino da meditazione — bottiglia", 54.0, "vini", 19),
            ("Calice di Vino della Casa", "", 7.0, "vini", 0),
            # Cocktail
            ("Spritz Aperol / Campari", "", 8.0, "cocktail", 1),
            ("Negroni", "", 8.0, "cocktail", 2),
            ("Negroni Sbagliato", "", 8.0, "cocktail", 3),
            ("Cuban Mojito", "", 8.0, "cocktail", 4),
            ("Moscow Mule", "", 8.0, "cocktail", 5),
            ("Gin Tonic / Lemon", "", 8.0, "cocktail", 6),
            ("Vodka Tonic / Lemon", "", 8.0, "cocktail", 7),
            ("Old Fashioned", "", 8.0, "cocktail", 8),
            ("Manhattan", "", 8.0, "cocktail", 9),
            ("Cosmopolitan", "", 8.0, "cocktail", 10),
            ("Hugo", "", 8.0, "cocktail", 11),
            ("Bellini", "", 8.0, "cocktail", 12),
            ("Whisky Sour", "", 8.0, "cocktail", 13),
            ("Cocktail Special della Casa", "", 10.0, "cocktail", 14),
            # Birre
            ("Birra dello Stretto 0.3", "Spina", 5.0, "birre", 1),
            ("Birra dello Stretto 0.5", "Spina", 7.0, "birre", 2),
            ("Paulaner Weissbier 0.3", "Spina", 5.0, "birre", 3),
            ("Paulaner Weissbier 0.5", "Spina", 7.0, "birre", 4),
            ("Paulaner Blonde 0.3", "Spina", 5.0, "birre", 5),
            ("Paulaner Blonde 0.5", "Spina", 7.0, "birre", 6),
            ("Paulaner Red 0.3", "Spina", 5.0, "birre", 7),
            ("Paulaner Red 0.5", "Spina", 7.0, "birre", 8),
            ("Heineken 33cl", "Bottiglia", 4.0, "birre", 9),
            ("Beck's 33cl", "Bottiglia", 4.0, "birre", 10),
            ("Moretti 33cl", "Bottiglia", 4.0, "birre", 11),
            ("Ceres 33cl", "Bottiglia", 4.5, "birre", 12),
            ("Birra Messina Cristalli di Sale 33cl", "Bottiglia", 4.5, "birre", 13),
            # Bevande
            ("Acqua naturale / frizzante 1/2L", "", 2.0, "bevande", 1),
            ("Acqua naturale / frizzante 1L", "", 3.0, "bevande", 2),
            ("Coca-Cola / Zero", "", 3.0, "bevande", 3),
            ("Chinotto", "", 3.0, "bevande", 4),
            ("Sprite / Fanta", "", 3.0, "bevande", 5),
            ("Lemon Soda", "", 3.0, "bevande", 6),
            ("The alla pesca / al limone", "", 3.0, "bevande", 7),
            ("Ginger Beer", "", 4.0, "bevande", 8),
            ("Schweppes tonica / lemon / pompelmo", "", 4.0, "bevande", 9),
            ("Succo di frutta", "Pera, pesca, ananas, mela, mirtillo, arancia rossa, ACE", 4.0, "bevande", 10),
            # Caffetteria
            ("Caffè Espresso", "", 1.5, "caffetteria", 1),
            ("Caffè Macchiato", "", 2.0, "caffetteria", 2),
            ("Caffè Doppio / Corretto", "", 2.5, "caffetteria", 3),
            ("Caffè Shakerato", "", 3.0, "caffetteria", 4),
            ("Caffè Americano", "", 3.5, "caffetteria", 5),
            ("Cappuccino", "", 4.0, "caffetteria", 6),
            ("Marocchino / Mocaccino / Pistacchioso", "", 2.5, "caffetteria", 7),
            ("Latte Macchiato", "", 2.0, "caffetteria", 8),
            ("Cioccolata Calda", "", 4.0, "caffetteria", 9),
            ("The Caldo & Tisane", "", 4.0, "caffetteria", 10),
            # Amari
            ("Limoncello", "", 6.0, "amari", 1),
            ("Amaro Averna", "", 6.0, "amari", 2),
            ("Vecchio Amaro del Capo", "", 6.0, "amari", 3),
            ("Jägermeister", "", 7.0, "amari", 4),
            ("Amaro Unicum", "", 7.0, "amari", 5),
            ("Grappa", "", 7.0, "amari", 6),
            # Antipasto (extra)
            ("Crocchette di Verdure e Mentuccia", "3 pezzi", 8.0, "antipasti", 0),
        ]
        docs = [
            MenuItem(name=n, description=d, price=p, category=c, order=o).model_dump()
            for (n, d, p, c, o) in defaults
        ]
        await db.menu.insert_many(docs)

    # Gallery (foto reali del locale - TripAdvisor)
    if await db.gallery.count_documents({}) == 0:
        gallery_urls = [
            ("https://dynamic-media-cdn.tripadvisor.com/media/photo-o/19/da/d4/5d/la-splendida-vista-di.jpg?w=1200&h=-1&s=1", "La splendida vista di Piazza Pretoria", 1),
            ("https://dynamic-media-cdn.tripadvisor.com/media/photo-o/28/18/53/4a/caption.jpg?w=1200&h=-1&s=1", "Plaza Pretoria", 2),
            ("https://dynamic-media-cdn.tripadvisor.com/media/photo-o/2e/13/7e/c4/caption.jpg?w=1200&h=1200&s=1", "Dalla nostra cucina", 3),
            ("https://dynamic-media-cdn.tripadvisor.com/media/photo-o/2e/13/7e/c3/caption.jpg?w=1200&h=1200&s=1", "Piatto della casa", 4),
            ("https://dynamic-media-cdn.tripadvisor.com/media/photo-o/2e/13/7e/c2/caption.jpg?w=1200&h=1200&s=1", "Specialità Plaza", 5),
            ("https://dynamic-media-cdn.tripadvisor.com/media/photo-o/2e/13/7e/c0/caption.jpg?w=1200&h=1200&s=1", "Pizza artigianale", 6),
            ("https://dynamic-media-cdn.tripadvisor.com/media/photo-o/2e/13/7e/c7/caption.jpg?w=1200&h=1200&s=1", "Sala interna", 7),
            ("https://dynamic-media-cdn.tripadvisor.com/media/photo-o/2d/ab/80/b7/caption.jpg?w=1200&h=1200&s=1", "Dolci della tradizione", 8),
            ("https://dynamic-media-cdn.tripadvisor.com/media/photo-o/2f/d1/f4/34/caption.jpg?w=1200&h=-1&s=1", "Atmosfera Plaza", 9),
            ("https://dynamic-media-cdn.tripadvisor.com/media/photo-o/19/da/e2/5b/colazione.jpg?w=1200&h=-1&s=1", "Pausa caffè", 10),
        ]
        docs = [GalleryImage(url=u, caption=c, order=o).model_dump() for (u, c, o) in gallery_urls]
        await db.gallery.insert_many(docs)

    # Update seed marker
    await db.meta.update_one({"id": "seed"}, {"$set": {"id": "seed", "version": SEED_VERSION}}, upsert=True)


@app.on_event("startup")
async def on_startup():
    try:
        await db.users.create_index("email", unique=True)
    except Exception as e:
        logger.warning(f"Index creation: {e}")
    await seed_admin()
    await seed_defaults()
    logger.info("Startup complete")


@app.on_event("shutdown")
async def on_shutdown():
    client.close()


# Include router
app.include_router(api_router)

app.add_middleware(
    CORSMiddleware,
    allow_credentials=True,
    allow_origins=os.environ.get('CORS_ORIGINS', '*').split(','),
    allow_methods=["*"],
    allow_headers=["*"],
)
