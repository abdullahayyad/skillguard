"""Controlled vocabulary for the catalog: 16 browse domains and a technology registry.

The domains follow the hub taxonomy proposal (one primary domain per skill,
detail pushed into facets). Technologies are the main entry point for users:
"show me every skill for Godot / Figma / Excel / Kubernetes / tax returns".

Each technology has an immutable ``id``, a display ``label``, a primary
``domain`` and a list of ``aliases``. Aliases are matched case-insensitively
on word boundaries against a skill's name, description and body, so they
must be specific enough not to fire on ordinary English ("go" is not an
alias for Go; "golang" is).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import cached_property

DOMAINS: dict[str, str] = {
    "software-development": "Software Development",
    "infrastructure-cloud-security": "Infrastructure, Cloud & Security",
    "data-analytics": "Data & Analytics",
    "ai-ml": "AI & Machine Learning",
    "documents-office": "Documents & Office Productivity",
    "writing-content": "Writing, Content & Communication",
    "design-visual-media": "Design & Visual Media",
    "audio-music": "Audio & Music",
    "business-operations": "Business, Strategy & Operations",
    "sales-marketing": "Sales & Marketing",
    "finance-accounting": "Finance & Accounting",
    "legal-compliance": "Legal, Compliance & Public Sector",
    "science-research": "Science, Research & Engineering",
    "healthcare": "Healthcare & Wellbeing",
    "education": "Education & Learning",
    "personal-lifestyle": "Personal Life, Lifestyle & Hobbies",
}

# Keywords that point to a domain when no known technology matches.
DOMAIN_KEYWORDS: dict[str, list[str]] = {
    "software-development": ["test suite", "testing", "release notes", "changelog", "website", "web app", "mobile app", "ui component", "distributed system", "microservice", "transaction", "code review", "refactor", "unit test", "debugging", "pull request", "frontend", "backend",
                             "api", "sdk", "compiler", "programming", "codebase", "commit", "linting", "typescript"],
    "infrastructure-cloud-security": ["deploy", "devops", "infrastructure", "observability", "incident", "security",
                                      "vulnerability", "threat model", "penetration", "malware", "audit log", "ci/cd"],
    "data-analytics": ["dataset", "sql", "dashboard", "analytics", "etl", "data pipeline", "statistics", "csv",
                       "spreadsheet", "visualization", "chart"],
    "ai-ml": ["llm", "llms", "prompt engineering", "ai agent", "ai agents", "multi-agent", "agentic", "fine-tuning",
              "embeddings", "rag", "machine learning", "neural network", "model training", "mcp server",
              "evaluation harness", "skill authoring", "language model"],
    "documents-office": ["ppt", "word document", "spreadsheet", "forms", "form", "scheduling", "docx", "pdf", "presentation", "slides", "spreadsheet", "calendar", "email", "meeting notes",
                         "project management", "task management"],
    "writing-content": ["faq", "content", "copy", "copywriting", "blog post", "article", "editing", "proofreading", "translation", "summarize", "summary",
                        "technical writing", "newsletter", "storytelling", "social media post"],
    "design-visual-media": ["image", "images", "subtitle", "render", "rendering", "infographic", "thumbnail", "design", "ui/ux", "logo", "brand", "illustration", "image generation", "3d model",
                            "animation", "video", "diagram", "typography", "color palette"],
    "audio-music": ["audio", "music", "podcast", "sound", "voice", "speech", "song", "midi"],
    "business-operations": ["automate", "workflow automation", "crm", "strategy", "operations", "sop", "procurement", "supply chain", "customer support", "hr",
                            "recruiting", "hiring", "okr", "startup", "business plan"],
    "sales-marketing": ["keyword", "survey", "landing page", "competitor", "brand awareness", "marketing", "seo", "sales", "crm", "lead", "campaign", "advertising", "conversion",
                        "market research", "growth"],
    "finance-accounting": ["finance", "accounting", "invoice", "bookkeeping", "tax", "valuation", "investment",
                           "portfolio", "budget", "payment", "trading"],
    "legal-compliance": ["legal", "contract", "compliance", "gdpr", "regulation", "policy", "privacy", "license",
                         "lawsuit", "patent", "terms of service"],
    "science-research": ["cryo-em", "microscopy", "simulation", "dataset analysis", "research", "scientific", "paper", "citation", "biology", "chemistry", "physics", "genomics",
                         "protein", "experiment", "laboratory", "mathematics", "engineering"],
    "healthcare": ["clinical", "medical", "patient", "health", "diagnosis", "fitness", "nutrition", "wellbeing",
                   "therapy", "fhir"],
    "education": ["lesson", "teach", "student", "tutor", "course", "curriculum", "quiz", "flashcard", "learning"],
    "personal-lifestyle": ["travel", "recipe", "cooking", "game", "hobby", "personal", "family", "fitness plan",
                           "journal", "habit"],
}


@dataclass(frozen=True)
class Technology:
    id: str
    label: str
    domain: str
    aliases: tuple[str, ...] = field(default_factory=tuple)

    @property
    def names(self) -> set[str]:
        return {self.label.lower(), self.id.replace("-", " ")}

    @property
    def ambiguous(self) -> bool:
        """True when the bare label is an ordinary English word ("Go", "Rust", "Linear")."""
        return self.id in AMBIGUOUS

    @cached_property
    def pattern(self) -> re.Pattern:
        """Matches the technology in free text (descriptions and bodies)."""
        terms = set(self.aliases) | (set() if self.ambiguous else self.names)
        return _compile(terms)

    @cached_property
    def name_pattern(self) -> re.Pattern:
        """Matches the technology in a kebab-case skill name, where even short labels are reliable."""
        return _compile(self.names | set(self.aliases) | {self.id})


def _compile(terms: set[str]) -> re.Pattern:
    ordered = sorted((t for t in terms if t), key=len, reverse=True)
    if not ordered:
        return re.compile(r"(?!x)x")  # never matches
    return re.compile(r"(?<![\w])(" + "|".join(re.escape(t) for t in ordered) + r")(?![\w])", re.IGNORECASE)


# Technologies whose label is also a common word. They match free text only
# through their specific aliases, and match skill names by label.
AMBIGUOUS = {"golang", "r-lang", "rust", "swift", "unity", "linear", "make-com", "neon", "spring", "express",
             "flask", "vault", "expo", "rails", "electron", "spark", "statistics", "git", "java", "quiz", "tax",
             "travel", "cooking", "podcast", "fitness", "translation", "copywriting", "trading", "contracts",
             "patents", "protein", "chemistry", "recruiting", "markdown", "seo", "chess", "accessibility", "css"}


def _t(id_: str, label: str, domain: str, *aliases: str) -> Technology:
    return Technology(id_, label, domain, tuple(a.lower() for a in aliases))


SD, INF, DATA, AI = "software-development", "infrastructure-cloud-security", "data-analytics", "ai-ml"
DOC, WRI, DES, AUD = "documents-office", "writing-content", "design-visual-media", "audio-music"
BIZ, MKT, FIN, LEG = "business-operations", "sales-marketing", "finance-accounting", "legal-compliance"
SCI, HLT, EDU, LIFE = "science-research", "healthcare", "education", "personal-lifestyle"

TECHNOLOGIES: list[Technology] = [
    # Game engines and interactive media
    _t("godot", "Godot", SD, "godot engine", "gdscript", "godot 4", "tscn"),
    _t("unity", "Unity", SD, "unity3d", "unity engine", "monobehaviour", "unity editor"),
    _t("unreal-engine", "Unreal Engine", SD, "unreal", "ue5", "ue4", "blueprints"),
    _t("bevy", "Bevy", SD, "bevy engine"),
    _t("phaser", "Phaser", SD, "phaser.js", "phaser 3"),
    _t("roblox", "Roblox", SD, "luau", "roblox studio"),
    # Languages
    _t("python", "Python", SD, "pytest", "pep 8", "pyproject"),
    _t("javascript", "JavaScript", SD, "ecmascript", "node.js", "nodejs"),
    _t("typescript", "TypeScript", SD, "tsconfig"),
    _t("rust", "Rust", SD, "rustc", "crates.io", "clippy"),
    _t("golang", "Go", SD, "golang", "go module", "goroutine"),
    _t("java", "Java", SD, "jvm", "maven", "gradle"),
    _t("kotlin", "Kotlin", SD, "kotlin multiplatform", "jetpack compose"),
    _t("swift", "Swift", SD, "swiftui", "xcode", "uikit"),
    _t("csharp", "C#", SD, "c#", ".net", "dotnet", "asp.net"),
    _t("cpp", "C++", SD, "c++", "cmake"),
    _t("php", "PHP", SD, "composer.json"),
    _t("ruby", "Ruby", SD, "rubygems"),
    _t("elixir", "Elixir", SD, "phoenix framework", "erlang"),
    _t("haskell", "Haskell", SD),
    _t("r-lang", "R", DATA, "r language", "tidyverse", "ggplot2", "rstudio", "cran"),
    _t("solidity", "Solidity", SD, "smart contract", "evm"),
    _t("bash", "Bash", SD, "shell script", "zsh", "posix shell"),
    # Web and app frameworks
    _t("react", "React", SD, "react.js", "reactjs", "jsx", "react hooks"),
    _t("nextjs", "Next.js", SD, "next.js", "nextjs", "app router"),
    _t("vue", "Vue", SD, "vue.js", "vuejs", "nuxt"),
    _t("angular", "Angular", SD, "angularjs"),
    _t("svelte", "Svelte", SD, "sveltekit"),
    _t("tailwind", "Tailwind CSS", SD, "tailwind", "tailwindcss"),
    _t("shadcn", "shadcn/ui", SD, "shadcn"),
    _t("django", "Django", SD),
    _t("fastapi", "FastAPI", SD),
    _t("flask", "Flask", SD),
    _t("rails", "Ruby on Rails", SD, "rails"),
    _t("laravel", "Laravel", SD),
    _t("spring", "Spring Boot", SD, "spring boot", "spring framework"),
    _t("express", "Express", SD, "express.js", "expressjs"),
    _t("nestjs", "NestJS", SD),
    _t("flutter", "Flutter", SD),
    _t("react-native", "React Native", SD, "react native"),
    _t("expo", "Expo", SD, "expo router", "eas build"),
    _t("android", "Android", SD, "android studio"),
    _t("ios", "iOS", SD, "ios app", "app store connect"),
    _t("electron", "Electron", SD),
    _t("tauri", "Tauri", SD),
    _t("wordpress", "WordPress", SD, "woocommerce"),
    _t("shopify", "Shopify", MKT, "liquid template"),
    _t("graphql", "GraphQL", SD),
    _t("playwright", "Playwright", SD),
    _t("cypress", "Cypress", SD),
    _t("jest", "Jest", SD, "vitest"),
    _t("git", "Git", SD, "git rebase", "git commit", "gitflow"),
    _t("github", "GitHub", SD, "github actions", "gh cli", "pull request"),
    _t("gitlab", "GitLab", SD, "gitlab ci"),
    _t("webassembly", "WebAssembly", SD, "wasm"),
    # Infrastructure, cloud and security
    _t("docker", "Docker", INF, "dockerfile", "docker compose", "container image"),
    _t("kubernetes", "Kubernetes", INF, "k8s", "kubectl", "helm"),
    _t("terraform", "Terraform", INF, "hcl", "opentofu"),
    _t("aws", "AWS", INF, "amazon web services", "aws lambda", "s3 bucket", "cloudformation", "aws cdk"),
    _t("azure", "Azure", INF, "microsoft azure", "azure functions", "bicep"),
    _t("gcp", "Google Cloud", INF, "gcp", "google cloud platform", "bigquery", "cloud run"),
    _t("cloudflare", "Cloudflare", INF, "cloudflare workers", "wrangler", "durable objects"),
    _t("vercel", "Vercel", INF),
    _t("netlify", "Netlify", INF),
    _t("ansible", "Ansible", INF),
    _t("linux", "Linux", INF, "systemd", "ubuntu", "debian"),
    _t("nginx", "Nginx", INF),
    _t("prometheus", "Prometheus", INF, "grafana"),
    _t("sentry", "Sentry", INF),
    _t("datadog", "Datadog", INF),
    _t("opentelemetry", "OpenTelemetry", INF, "otel"),
    _t("semgrep", "Semgrep", INF),
    _t("codeql", "CodeQL", INF),
    _t("owasp", "OWASP", INF, "owasp top 10"),
    _t("burp-suite", "Burp Suite", INF),
    _t("vault", "HashiCorp Vault", INF, "hashicorp vault"),
    # Databases and data
    _t("postgresql", "PostgreSQL", DATA, "postgres", "psql", "pgvector"),
    _t("mysql", "MySQL", DATA, "mariadb"),
    _t("sqlite", "SQLite", DATA),
    _t("mongodb", "MongoDB", DATA, "mongo"),
    _t("redis", "Redis", DATA),
    _t("supabase", "Supabase", DATA),
    _t("firebase", "Firebase", DATA, "firestore"),
    _t("neon", "Neon", DATA, "neon postgres", "neon database"),
    _t("prisma", "Prisma", DATA),
    _t("drizzle", "Drizzle ORM", DATA, "drizzle"),
    _t("snowflake", "Snowflake", DATA),
    _t("databricks", "Databricks", DATA),
    _t("dbt", "dbt", DATA, "dbt core"),
    _t("spark", "Apache Spark", DATA, "pyspark", "apache spark"),
    _t("kafka", "Apache Kafka", DATA, "kafka"),
    _t("airflow", "Apache Airflow", DATA, "airflow"),
    _t("pandas", "pandas", DATA, "dataframe", "polars"),
    _t("jupyter", "Jupyter", DATA, "jupyter notebook", "ipynb"),
    _t("tableau", "Tableau", DATA),
    _t("power-bi", "Power BI", DATA, "powerbi", "dax"),
    _t("looker", "Looker", DATA, "lookml"),
    _t("elasticsearch", "Elasticsearch", DATA, "opensearch", "kibana"),
    _t("d3", "D3.js", DATA, "d3.js", "d3js"),
    _t("matplotlib", "Matplotlib", DATA, "seaborn", "plotly"),
    # AI and ML
    _t("claude-api", "Claude API", AI, "anthropic api", "anthropic sdk", "claude agent sdk", "messages api"),
    _t("claude-code", "Claude Code", AI, "claude code", "claude.md", "slash command", "subagent"),
    _t("openai-api", "OpenAI API", AI, "openai api", "openai sdk", "gpt-4", "chatgpt api"),
    _t("gemini", "Gemini", AI, "gemini api", "google genai"),
    _t("mcp", "Model Context Protocol", AI, "mcp", "mcp server", "model context protocol", "fastmcp"),
    _t("agent-skills", "Agent Skills", AI, "skill.md", "agent skill", "agent skills", "skill authoring"),
    _t("langchain", "LangChain", AI, "langgraph", "langsmith"),
    _t("llamaindex", "LlamaIndex", AI, "llama index"),
    _t("pytorch", "PyTorch", AI),
    _t("tensorflow", "TensorFlow", AI, "keras"),
    _t("scikit-learn", "scikit-learn", AI, "sklearn"),
    _t("hugging-face", "Hugging Face", AI, "huggingface", "transformers library", "hf hub", "datasets library"),
    _t("vllm", "vLLM", AI),
    _t("ollama", "Ollama", AI),
    _t("rag", "RAG", AI, "retrieval augmented generation", "retrieval-augmented", "vector database", "embeddings"),
    _t("prompt-engineering", "Prompt engineering", AI, "prompt engineering", "system prompt", "few-shot"),
    _t("llm-evals", "LLM evaluation", AI, "llm eval", "evals", "llm-as-judge", "benchmarking models"),
    _t("pinecone", "Pinecone", AI),
    _t("weights-biases", "Weights & Biases", AI, "wandb", "weights & biases"),
    # Documents and office
    _t("microsoft-word", "Microsoft Word", DOC, "docx", ".docx", "word document"),
    _t("microsoft-excel", "Microsoft Excel", DOC, "excel", "xlsx", ".xlsx", "openpyxl"),
    _t("microsoft-powerpoint", "Microsoft PowerPoint", DOC, "powerpoint", "pptx", ".pptx"),
    _t("pdf", "PDF", DOC, "pdf files", "pdf forms", "pypdf", "pdfplumber"),
    _t("google-docs", "Google Docs", DOC),
    _t("google-sheets", "Google Sheets", DOC),
    _t("google-slides", "Google Slides", DOC),
    _t("google-drive", "Google Drive", DOC),
    _t("gmail", "Gmail", DOC),
    _t("google-calendar", "Google Calendar", DOC),
    _t("outlook", "Microsoft Outlook", DOC),
    _t("microsoft-teams", "Microsoft Teams", DOC, "ms teams"),
    _t("sharepoint", "SharePoint", DOC, "onedrive"),
    _t("notion", "Notion", DOC, "notion api", "notion page", "notion database"),
    _t("obsidian", "Obsidian", DOC, "obsidian vault"),
    _t("confluence", "Confluence", DOC),
    _t("jira", "Jira", DOC),
    _t("linear", "Linear", DOC, "linear issue", "linear app"),
    _t("asana", "Asana", DOC),
    _t("trello", "Trello", DOC),
    _t("airtable", "Airtable", DOC),
    _t("slack", "Slack", DOC, "slack message", "slack channel"),
    _t("discord", "Discord", DOC, "discord bot"),
    _t("markdown", "Markdown", DOC, "mdx"),
    _t("latex", "LaTeX", DOC, "overleaf"),
    # Writing and content
    _t("seo-writing", "SEO content", WRI, "seo article", "blog post", "seo content"),
    _t("technical-writing", "Technical writing", WRI, "technical writing", "api docs"),
    _t("translation", "Translation", WRI, "localization", "i18n", "l10n"),
    _t("copywriting", "Copywriting", WRI, "copywriting", "landing page copy"),
    _t("social-media", "Social media", WRI, "twitter", "x.com", "linkedin post", "instagram", "tiktok"),
    _t("newsletter", "Newsletter", WRI, "substack", "beehiiv"),
    _t("screenwriting", "Screenwriting", WRI, "screenplay", "script writing"),
    _t("fiction-writing", "Fiction writing", WRI, "short story", "fiction"),
    # Design and visual media
    _t("figma", "Figma", DES, "figjam", "figma file"),
    _t("canva", "Canva", DES),
    _t("adobe-photoshop", "Adobe Photoshop", DES, "photoshop"),
    _t("adobe-illustrator", "Adobe Illustrator", DES, "illustrator"),
    _t("svg", "SVG", DES, "vector graphics"),
    _t("blender", "Blender", DES, "bpy", "blender python"),
    _t("threejs", "Three.js", DES, "three.js", "threejs", "webgl", "react three fiber"),
    _t("p5js", "p5.js", DES, "p5.js", "generative art"),
    _t("remotion", "Remotion", DES),
    _t("ffmpeg", "FFmpeg", DES),
    _t("after-effects", "Adobe After Effects", DES, "after effects"),
    _t("davinci-resolve", "DaVinci Resolve", DES, "davinci"),
    _t("mermaid", "Mermaid", DES, "mermaid diagram", "mermaid.js"),
    _t("excalidraw", "Excalidraw", DES),
    _t("stable-diffusion", "Image generation models", DES, "stable diffusion", "midjourney", "dall-e", "comfyui"),
    _t("pixel-art", "Pixel art", DES, "pixel art", "sprite sheet", "aseprite"),
    _t("cad", "CAD", DES, "autocad", "fusion 360", "solidworks", "openscad", "freecad"),
    _t("css", "CSS", DES, "stylesheet", "scss", "sass"),
    _t("accessibility", "Accessibility", DES, "wcag", "a11y"),
    # Audio and music
    _t("elevenlabs", "ElevenLabs", AUD),
    _t("whisper", "Whisper", AUD, "speech to text", "transcription"),
    _t("text-to-speech", "Text-to-speech", AUD, "text to speech", "tts"),
    _t("music-production", "Music production", AUD, "daw", "ableton", "logic pro", "fl studio", "midi"),
    _t("podcast", "Podcast", AUD, "podcasting"),
    _t("strudel", "Live-coded music", AUD, "strudel", "sonic pi", "tidalcycles"),
    # Business and operations
    _t("salesforce", "Salesforce", MKT, "soql"),
    _t("hubspot", "HubSpot", MKT),
    _t("zendesk", "Zendesk", BIZ),
    _t("intercom", "Intercom", BIZ),
    _t("zapier", "Zapier", BIZ),
    _t("n8n", "n8n", BIZ),
    _t("make-com", "Make", BIZ, "make.com", "integromat"),
    _t("okrs", "OKRs and strategy", BIZ, "okr", "okrs", "swot", "business model canvas"),
    _t("product-management", "Product management", BIZ, "prd", "product requirements", "roadmap", "user stories"),
    _t("recruiting", "Recruiting", BIZ, "job description"),
    _t("customer-support", "Customer support", BIZ, "support ticket", "helpdesk"),
    # Sales and marketing
    _t("google-ads", "Google Ads", MKT, "adwords"),
    _t("meta-ads", "Meta Ads", MKT, "facebook ads", "instagram ads"),
    _t("google-analytics", "Google Analytics", MKT, "ga4"),
    _t("seo", "SEO", MKT, "search engine optimization", "schema markup", "keyword research", "serp"),
    _t("email-marketing", "Email marketing", MKT, "mailchimp", "klaviyo", "email campaign", "drip campaign"),
    _t("mailchimp", "Mailchimp", MKT),
    _t("cold-outreach", "Sales outreach", MKT, "cold email", "prospecting", "lead generation"),
    # Finance
    _t("stripe", "Stripe", FIN),
    _t("paypal", "PayPal", FIN),
    _t("quickbooks", "QuickBooks", FIN),
    _t("xero", "Xero", FIN),
    _t("financial-modeling", "Financial modeling", FIN, "dcf", "financial model", "valuation", "lbo"),
    _t("tax", "Tax", FIN, "tax return", "irs", "vat"),
    _t("crypto", "Cryptocurrency", FIN, "bitcoin", "ethereum", "defi", "web3", "blockchain"),
    _t("trading", "Trading and markets", FIN, "stock market", "backtesting", "algorithmic trading", "options trading"),
    _t("sec-filings", "SEC filings", FIN, "10-k", "10-q", "edgar"),
    # Legal and compliance
    _t("contracts", "Contracts", LEG, "contract review", "nda", "msa", "redline"),
    _t("gdpr", "GDPR and privacy", LEG, "gdpr", "ccpa", "hipaa", "data protection"),
    _t("soc2", "SOC 2", LEG, "soc 2", "iso 27001"),
    _t("patents", "Patents and IP", LEG, "patent", "trademark", "uspto"),
    # Science and engineering
    _t("bioinformatics", "Bioinformatics", SCI, "genomics", "rna-seq", "single-cell", "scanpy", "biopython", "bioconductor"),
    _t("chemistry", "Chemistry", SCI, "rdkit", "cheminformatics", "molecule"),
    _t("protein", "Protein science", SCI, "protein structure", "alphafold"),
    _t("pubmed", "PubMed", SCI, "pubmed", "medline"),
    _t("arxiv", "arXiv", SCI),
    _t("zotero", "Zotero", SCI, "bibtex", "citation manager"),
    _t("matlab", "MATLAB", SCI, "simulink"),
    _t("gis", "GIS and maps", SCI, "geospatial", "qgis", "geopandas", "openstreetmap", "mapbox"),
    _t("statistics", "Statistics", SCI, "statsmodels", "hypothesis testing", "regression analysis", "bayesian"),
    _t("astronomy", "Astronomy", SCI, "astropy"),
    _t("electronics", "Electronics and embedded", SCI, "arduino", "raspberry pi", "esp32", "pcb", "kicad"),
    _t("robotics", "Robotics", SCI, "ros2", "ros 2", "robot operating system"),
    _t("quantum", "Quantum computing", SCI, "qiskit", "quantum circuit"),
    # Healthcare
    _t("fhir", "FHIR and health records", HLT, "hl7", "ehr", "electronic health record"),
    _t("clinical-docs", "Clinical documentation", HLT, "clinical note", "soap note", "discharge summary"),
    _t("clinical-trials", "Clinical trials", HLT, "clinicaltrials.gov", "clinical trial"),
    _t("medical-coding", "Medical coding", HLT, "icd-10", "cpt code"),
    _t("fitness", "Fitness and nutrition", HLT, "workout", "meal plan", "nutrition", "calorie"),
    _t("mental-health", "Mental wellbeing", HLT, "mental health", "mindfulness", "cbt"),
    # Education
    _t("lesson-planning", "Lesson planning", EDU, "lesson plan", "curriculum", "syllabus"),
    _t("flashcards", "Flashcards and study", EDU, "anki", "flashcard", "spaced repetition"),
    _t("language-learning", "Language learning", EDU, "language learning", "vocabulary practice"),
    _t("quiz", "Assessments and quizzes", EDU, "quiz", "exam questions", "rubric"),
    # Personal and hobbies
    _t("travel", "Travel planning", LIFE, "itinerary", "trip planning"),
    _t("cooking", "Cooking", LIFE, "recipe", "meal prep"),
    _t("chess", "Chess", LIFE),
    _t("tabletop-rpg", "Tabletop RPGs", LIFE, "dungeons & dragons", "d&d", "dungeon master", "ttrpg"),
    _t("interactive-fiction", "Interactive fiction", LIFE, "text adventure", "twine", "ink script"),
    _t("personal-finance", "Personal finance", LIFE, "personal budget", "household budget", "ynab"),
    _t("home-assistant", "Home automation", LIFE, "home assistant", "smart home"),
]

TECH_BY_ID: dict[str, Technology] = {t.id: t for t in TECHNOLOGIES}


def normalize(text: str) -> str:
    return re.sub(r"[^a-z0-9+#.]+", " ", text.lower()).strip()


def resolve_technology(query: str) -> Technology | None:
    """Map free user input ("Godot 4", "next.js", "k8s") to a known technology."""
    q = query.strip().lower()
    if q in TECH_BY_ID:
        return TECH_BY_ID[q]
    for tech in TECHNOLOGIES:
        names = {tech.label.lower(), tech.id, *tech.aliases}
        if q in names or normalize(q) in {normalize(n) for n in names}:
            return tech
    return None
