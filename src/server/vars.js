import dotenv from "dotenv";
import { fileURLToPath } from "url";
import path from "path";

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const JWT_SECRET = process.env.JWT_SECRET;
const JWT_REFRESH_SECRET = process.env.JWT_REFRESH_SECRET;

const LAVA_API_KEY = process.env.LAVA_API_KEY;
const RESEND_API_KEY = process.env.RESEND_API_KEY;
const HCAPTCHA_SECRET = process.env.HCAPTCHA_SECRET;
const HCAPTCHA_SITEKEY = process.env.HCAPTCHA_SITEKEY;

const TG_BOT_API = process.env.TG_BOT_API;
const TG_BOT_TOKEN = process.env.TG_BOT_TOKEN;
const TG_EVENTS_GROUP_ID = process.env.TG_EVENTS_GROUP_ID;

const DISCORD_WEBHOOK_URL = process.env.DISCORD_WEBHOOK_URL;

const ASSETS_PATH = path.join(__dirname, "../assets");

const DATA_PATH = process.env.DATA_PATH;
const DATA_INDEX_PATH = path.join(DATA_PATH, "index.json");
const DATA_USERS_PATH = path.join(DATA_PATH, "users");
const DATA_PROJECTS_PATH = path.join(DATA_PATH, "projects");
const DATA_STUDIOS_PATH = path.join(DATA_PATH, "studios");

const ROLES = [
	"dasher", // New Dasher
	"dasher+", // Dasher
	"dash-supporter", // Dash Supporter
	"dt-moderator", // Dash Team: Moderator
	"dashteam" // Dash Team: Developer
];

const FORBIDDEN_USERNAMES = [
	"user",
	"unknown",
	"dashteam",
	"__proto__",
	"upload-avatar",
	"avatars",
	"set-description",
	"set-gradient",
	"set-avatar-frame",
	"set-recommended-project",
	"add-link",
	"update-link",
	"remove-link"
];

const PLANS_DAYS = {
	[process.env.OFFER_ID_30_DAYS]: 30,
	[process.env.OFFER_ID_90_DAYS]: 90,
	[process.env.OFFER_ID_180_DAYS]: 180,
	[process.env.OFFER_ID_360_DAYS]: 360
};

export {
	JWT_SECRET,
	JWT_REFRESH_SECRET,

	LAVA_API_KEY,
	RESEND_API_KEY,
	HCAPTCHA_SECRET,
	HCAPTCHA_SITEKEY,

	TG_BOT_API,
	TG_BOT_TOKEN,
	TG_EVENTS_GROUP_ID,

	DISCORD_WEBHOOK_URL,

	ASSETS_PATH,

	DATA_PATH,
	DATA_INDEX_PATH,
	DATA_USERS_PATH,
	DATA_PROJECTS_PATH,
	DATA_STUDIOS_PATH,

	ROLES,

	FORBIDDEN_USERNAMES,

	PLANS_DAYS
};
