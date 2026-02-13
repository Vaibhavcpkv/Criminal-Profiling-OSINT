# core/worker.py

from PyQt6.QtCore import QObject, pyqtSignal
from datetime import datetime
import re

from modules.twitter_scraper import scrape_twitter_profile
from modules.reddit_scraper import scrape_reddit_user
from modules.github_scraper import scrape_github_user
from modules.dark_web_checker import check_dark_web
from modules.email_profiler import EmailProfiler  # ✅ UPDATED
from modules.phone_profiler import profile_phone
from modules.sherlock.sherlock_service import run_sherlock

from app.db import SessionLocal
from app.models import Suspect, Finding


class Worker(QObject):
    progress = pyqtSignal(str)
    results_ready = pyqtSignal(dict)
    finished = pyqtSignal()

    def __init__(self, db_manager=None):
        super().__init__()
        self.db_manager = db_manager  # kept for compatibility

    # ---------------- DB HELPERS ---------------- #
    
    def _create_suspect(self, input_type: str, input_value: str, discovered_from: int = None, depth: int = 0) -> int:
        """Create suspect with optional parent relationship"""
        db = SessionLocal()
        try:
            s = Suspect(
                input_type=input_type,
                input_value=input_value,
                created_at=datetime.utcnow(),
                scan_date=datetime.utcnow(),
                discovered_from=discovered_from,  # NEW: Track parent
                depth=depth  # NEW: Track depth
            )
            db.add(s)
            db.flush()
            db.commit()
            return s.id
        except Exception as e:
            db.rollback()
            self.progress.emit(f"[X] DB error creating suspect: {e}")
            raise
        finally:
            db.close()

    def _add_finding(
        self,
        suspect_id: int,
        ftype: str,
        value: str,
        source_url: str = "",
        source_name: str = "",
        confidence: str = "low",
        extra: dict | None = None,
        custom_timestamp: datetime | None = None,
    ):
        """Add finding with optional custom timestamp"""
        db = SessionLocal()
        try:
            f = Finding(
                suspect_id=suspect_id,
                type=ftype,
                value=value or "",
                source_url=source_url or "",
                source_name=source_name or "",
                confidence=confidence,
                captured_at=custom_timestamp if custom_timestamp else datetime.utcnow(),
                extra_json=extra or {},
            )
            db.add(f)
            db.commit()
        except Exception as e:
            db.rollback()
            self.progress.emit(f"[X] DB error adding finding ({ftype}): {e}")
        finally:
            db.close()

    # ---------------- MAIN WORKER ---------------- #
    
    def run_scans(self, identifier: str):
        all_scraped = {}
        
        try:
            # ---- TRIAGE (with phone detection) ----
            digit_count = len(re.findall(r'\d', identifier))
            
            if digit_count >= 10 and any(c.isdigit() for c in identifier):
                id_type = "phone"
            elif "@" in identifier:
                id_type = "email"
            elif "." in identifier:
                id_type = "domain"
            else:
                id_type = "username"
            
            self.progress.emit(f"[*] Identifier '{identifier}' detected as: {id_type}")
            
            suspect_id = self._create_suspect(id_type, identifier)
            all_scraped["_suspect_id"] = suspect_id
            self.progress.emit(f"[+] Suspect ID: {suspect_id}")

            # ================= PHONE ================= #
            if id_type == "phone":
                phone_start = datetime.utcnow()
                try:
                   self.progress.emit("[+] Running Phone profile …")
                   ph = profile_phone(identifier)
                   all_scraped["phone"] = ph
        
                   # Normalized info
                   norm = ph.get("normalized", {})
                   if norm.get("country_code"):
                    self._add_finding(
                 suspect_id,
                "phone_country",
                norm["country_code"],
                source_name="Normalization",
                confidence="high",
                custom_timestamp=phone_start
                )
        
                   if norm.get("local"):
                    self._add_finding(
                suspect_id,
                "phone_local",
                norm["local"],
                source_name="Normalization",
                confidence="high",
                custom_timestamp=phone_start
               )
        
                   if norm.get("international"):
                    self._add_finding(
                 suspect_id,
                "phone_international",
                norm["international"],
                source_name="Normalization",
                confidence="high",
                custom_timestamp=phone_start
                   )
        
                   # Carrier info (NEW!)
                   carrier_info = ph.get("carrier_info", {})
                   if carrier_info.get("carrier_name"):
                    self._add_finding(
                 suspect_id,
                 "phone_carrier",
                carrier_info["carrier_name"],
                source_name="Carrier Lookup",
                confidence="high",
                custom_timestamp=phone_start
                 )
        
                   if carrier_info.get("type"):
                    self._add_finding(
                suspect_id,
                "phone_type",
                carrier_info["type"],
                source_name="Number Type",
                confidence="high",
                custom_timestamp=phone_start
                  )
        
                   # Location info (NEW!)
                   location_info = ph.get("location_info", {})
                   if location_info.get("region"):
                    self._add_finding(
                suspect_id,
                "phone_region",
                location_info["region"],
                source_name="Geolocation",
                confidence="high",
                custom_timestamp=phone_start
                 )
        
                   if location_info.get("country_code"):
                    self._add_finding(
                suspect_id,
                "phone_country_code",
                location_info["country_code"],
                source_name="Geolocation",
                confidence="high",
                custom_timestamp=phone_start
                  )
        
                  # Timezone info (NEW!)
                   timezone_info = ph.get("timezone_info", {})
                   if timezone_info.get("primary_timezone"):
                    self._add_finding(
                suspect_id,
                "phone_timezone",
                timezone_info["primary_timezone"],
                source_name="Timezone Lookup",
                confidence="high",
                custom_timestamp=phone_start
                 )
        
                # Validity info (NEW!)
                   validity = ph.get("validity", {})
                   if validity.get("is_valid") is not None:
                    self._add_finding(
                suspect_id,
                "phone_validity",
                "Valid" if validity["is_valid"] else "Invalid",
                source_name="Validation",
                confidence="high",
                custom_timestamp=phone_start
                 )
        
                # Web mentions
                   for mention in ph.get("web_mentions", [])[:20]:
                    self._add_finding(
                suspect_id,
                "phone_web_mention",
                mention.get("title", ""),
                source_url=mention.get("url", ""),
                source_name="Web Search",
                confidence="medium",
                extra=mention,
                custom_timestamp=phone_start
                  )
        
                  # Social mentions
                   for social in ph.get("social_mentions", [])[:10]:
                    self._add_finding(
                suspect_id,
                "phone_social_hint",
                f"{social.get('platform')}: {social.get('possible_profile', '')}",
                source_url=social.get("possible_profile", ""),
                source_name=social.get("platform", "Social"),
                confidence="low",
                extra=social,
                custom_timestamp=phone_start
                  )
        
                    self.progress.emit("[*] Phone profile complete.")
                except Exception as e:
                  self.progress.emit(f"[X] Phone profile failed: {e}")

            # ================= EMAIL ================= #
            elif id_type == "email":
                email_start = datetime.utcnow()
                try:
                    self.progress.emit("[+] Running Enhanced Email profile …")
                    
                    # Initialize email profiler with HIBP API key
                    from config.settings import HIBP_API_KEY
                    profiler = EmailProfiler(hibp_api_key=HIBP_API_KEY if HIBP_API_KEY else None)
                    
                    # Run comprehensive email profiling
                    em = profiler.profile_email(identifier)
                    all_scraped["email"] = em
                    
                    # Process all findings from new profiler
                    for finding in em.get('findings', []):
                        finding_type = finding.get('type', 'email_info')
                        finding_status = finding.get('status', 'unknown')
                        finding_message = finding.get('message', '')
                        confidence = finding.get('confidence', 'medium')
                        
                        self._add_finding(
                            suspect_id,
                            f"email_{finding_type}",
                            finding_message,
                            source_name=finding_type.upper(),
                            confidence=confidence,
                            extra=finding.get('details', {}),
                            custom_timestamp=email_start
                        )
                    
                    # Save breach details (high priority)
                    breaches = em.get('breaches', {})
                    if breaches.get('success') and breaches.get('count', 0) > 0:
                        self.progress.emit(f"[⚠️] BREACH ALERT: {breaches['count']} breach(es) found!")
                        
                        for breach in breaches.get('breaches', [])[:10]:  # Top 10
                            self._add_finding(
                                suspect_id,
                                "data_breach",
                                f"{breach.get('name')} - {breach.get('title', 'N/A')}",
                                source_name="HIBP",
                                source_url=f"https://haveibeenpwned.com/account/{identifier}",
                                confidence="high",
                                extra={
                                    'breach_date': breach.get('breach_date'),
                                    'pwn_count': breach.get('pwn_count'),
                                    'data_classes': breach.get('data_classes', []),
                                    'description': breach.get('description', '')[:200]
                                },
                                custom_timestamp=email_start
                            )
                    
                    # Save paste exposures
                    pastes = em.get('pastes', {})
                    if pastes.get('success') and pastes.get('count', 0) > 0:
                        self.progress.emit(f"[⚠️] PASTE EXPOSURE: {pastes['count']} paste(s) found!")
                        
                        for paste in pastes.get('pastes', [])[:5]:  # Top 5
                            self._add_finding(
                                suspect_id,
                                "paste_exposure",
                                f"{paste.get('source')} - {paste.get('title', 'No title')}",
                                source_name="HIBP Pastes",
                                confidence="high",
                                extra=paste,
                                custom_timestamp=email_start
                            )
                    
                    # Save MX records
                    mx_records = em.get('mx_records', {})
                    if mx_records.get('valid'):
                        for mx_server in mx_records.get('mx_servers', [])[:5]:
                            self._add_finding(
                                suspect_id,
                                "mail_server",
                                mx_server,
                                source_name="DNS",
                                confidence="high",
                                custom_timestamp=email_start
                            )
                    
                    # Save WHOIS info
                    whois_info = em.get('whois', {})
                    if whois_info.get('success'):
                        if whois_info.get('registrar'):
                            self._add_finding(
                                suspect_id,
                                "domain_registrar",
                                whois_info['registrar'],
                                source_name="WHOIS",
                                confidence="high",
                                custom_timestamp=email_start
                            )
                        
                        if whois_info.get('creation_date') and whois_info['creation_date'] != 'Unknown':
                            self._add_finding(
                                suspect_id,
                                "domain_created",
                                str(whois_info['creation_date']),
                                source_name="WHOIS",
                                confidence="high",
                                custom_timestamp=email_start
                            )
                        
                        if whois_info.get('org') and whois_info['org'] != 'Unknown':
                            self._add_finding(
                                suspect_id,
                                "domain_organization",
                                whois_info['org'],
                                source_name="WHOIS",
                                confidence="medium",
                                custom_timestamp=email_start
                            )
                    
                    # Save reputation info
                    reputation = em.get('reputation', {})
                    if reputation:
                        self._add_finding(
                            suspect_id,
                            "email_reputation",
                            f"Score: {reputation.get('score', 0)}/100 - Risk: {reputation.get('risk_level', 'unknown')}",
                            source_name="Reputation Analysis",
                            confidence="medium",
                            extra={'flags': reputation.get('flags', [])},
                            custom_timestamp=email_start
                        )
                    
                    self.progress.emit("[✓] Enhanced Email profile complete.")
                    
                except Exception as e:
                    self.progress.emit(f"[✗] Email profile failed: {e}")
                    import traceback
                    self.progress.emit(f"[DEBUG] {traceback.format_exc()}")

            # ================= DOMAIN ================= #
            elif id_type == "domain":
                domain_start = datetime.utcnow()
                try:
                    self.progress.emit("[+] Running Domain analysis …")
                    
                    # Use email profiler for domain analysis
                    from config.settings import HIBP_API_KEY
                    profiler = EmailProfiler(hibp_api_key=HIBP_API_KEY if HIBP_API_KEY else None)
                    dm = profiler.profile_email(f"test@{identifier}")
                    all_scraped["domain"] = dm
                    
                    # Save WHOIS info
                    whois_info = dm.get('whois', {})
                    if whois_info.get('success'):
                        if whois_info.get('registrar'):
                            self._add_finding(
                                suspect_id,
                                "domain_registrar",
                                whois_info['registrar'],
                                source_name="WHOIS",
                                confidence="high",
                                custom_timestamp=domain_start
                            )
                        
                        if whois_info.get('creation_date') and whois_info['creation_date'] != 'Unknown':
                            self._add_finding(
                                suspect_id,
                                "domain_created",
                                str(whois_info['creation_date']),
                                source_name="WHOIS",
                                confidence="high",
                                custom_timestamp=domain_start
                            )
                        
                        if whois_info.get('org') and whois_info['org'] != 'Unknown':
                            self._add_finding(
                                suspect_id,
                                "domain_organization",
                                whois_info['org'],
                                source_name="WHOIS",
                                confidence="medium",
                                custom_timestamp=domain_start
                            )
                    
                    # Save MX records
                    mx_records = dm.get('mx_records', {})
                    if mx_records.get('valid'):
                        for mx_server in mx_records.get('mx_servers', [])[:5]:
                            self._add_finding(
                                suspect_id,
                                "mail_server",
                                mx_server,
                                source_name="DNS",
                                confidence="high",
                                custom_timestamp=domain_start
                            )
                    
                    self.progress.emit("[*] Domain analysis complete.")
                except Exception as e:
                    self.progress.emit(f"[X] Domain analysis failed: {e}")

            # ================= USERNAME ================= #
            elif id_type == "username":
                # ---- TWITTER ----
                twitter_start = datetime.utcnow()
                try:
                    self.progress.emit("[+] Running Twitter scan …")
                    tw = scrape_twitter_profile(identifier)
                    all_scraped["twitter"] = tw
                    
                    if tw.get("display_name"):
                        self._add_finding(
                            suspect_id,
                            "twitter_display_name",
                            tw["display_name"],
                            source_url=f"https://twitter.com/{identifier}",
                            source_name="Twitter",
                            confidence="high",
                            custom_timestamp=twitter_start
                        )
                    
                    if tw.get("bio"):
                        self._add_finding(
                            suspect_id,
                            "twitter_bio",
                            tw["bio"],
                            source_url=f"https://twitter.com/{identifier}",
                            source_name="Twitter",
                            confidence="high",
                            custom_timestamp=twitter_start
                        )
                    
                    if tw.get("followers") is not None:
                        self._add_finding(
                            suspect_id,
                            "twitter_followers",
                            str(tw["followers"]),
                            source_url=f"https://twitter.com/{identifier}",
                            source_name="Twitter",
                            confidence="high",
                            custom_timestamp=twitter_start
                        )
                    
                    if tw.get("joined"):
                        self._add_finding(
                            suspect_id,
                            "twitter_joined",
                            tw["joined"],
                            source_url=f"https://twitter.com/{identifier}",
                            source_name="Twitter",
                            confidence="medium",
                            custom_timestamp=twitter_start
                        )
                    
                    for i, tweet in enumerate(tw.get("tweets", [])[:5], 1):
                        self._add_finding(
                            suspect_id,
                            f"twitter_tweet",
                            tweet[:200],
                            source_url=f"https://twitter.com/{identifier}",
                            source_name="Twitter",
                            confidence="medium",
                            custom_timestamp=twitter_start
                        )
                    
                    self.progress.emit("[*] Twitter scan complete.")
                except Exception as e:
                    self.progress.emit(f"[X] Twitter scan failed: {e}")

                # ---- REDDIT ----
                reddit_start = datetime.utcnow()
                try:
                    self.progress.emit("[+] Running Reddit scan …")
                    rd = scrape_reddit_user(identifier)
                    all_scraped["reddit"] = rd
                    
                    if rd and rd.get("total_karma") is not None:
                        self._add_finding(
                            suspect_id,
                            "reddit_karma",
                            str(rd["total_karma"]),
                            source_url=f"https://reddit.com/u/{identifier}",
                            source_name="Reddit",
                            confidence="medium",
                            custom_timestamp=reddit_start
                        )
                    
                    if rd and rd.get("creation_date"):
                        self._add_finding(
                            suspect_id,
                            "reddit_account_created",
                            rd["creation_date"],
                            source_url=f"https://reddit.com/u/{identifier}",
                            source_name="Reddit",
                            confidence="high",
                            custom_timestamp=reddit_start
                        )
                    
                    for i, post in enumerate(rd.get("posts", [])[:3], 1):
                        self._add_finding(
                            suspect_id,
                            "reddit_post",
                            post[:150],
                            source_url=f"https://reddit.com/u/{identifier}",
                            source_name="Reddit",
                            confidence="low",
                            custom_timestamp=reddit_start
                        )
                    
                    self.progress.emit("[*] Reddit scan complete.")
                except Exception as e:
                    self.progress.emit(f"[X] Reddit scan failed: {e}")

                # ---- GITHUB ----
                github_start = datetime.utcnow()
                try:
                    self.progress.emit("[+] Running GitHub scan …")
                    gh = scrape_github_user(identifier)
                    all_scraped["github"] = gh
                    
                    prof = gh.get("profile", {})
                    for k, v in prof.items():
                        if v is not None:
                            self._add_finding(
                                suspect_id,
                                f"github_{k}",
                                str(v),
                                source_url=f"https://github.com/{identifier}",
                                source_name="GitHub",
                                confidence="high",
                                custom_timestamp=github_start
                            )
                    
                    self.progress.emit("[*] GitHub scan complete.")
                except Exception as e:
                    self.progress.emit(f"[X] GitHub scan failed: {e}")

                # ---- SHERLOCK ----
                sherlock_start = datetime.utcnow()
                try:
                    self.progress.emit("[+] Running Sherlock username scan …")
                    sh_results = run_sherlock(identifier)
                    all_scraped["sherlock"] = sh_results
                    
                    for acc in sh_results:
                        self._add_finding(
                            suspect_id,
                            "username_presence",
                            acc.get("platform", ""),
                            source_url=acc.get("profile_url", ""),
                            source_name="Sherlock",
                            confidence="medium",
                            extra={
                                "username": acc.get("username"),
                                "score": acc.get("confidence"),
                            },
                            custom_timestamp=sherlock_start
                        )
                    
                    self.progress.emit(f"[*] Sherlock scan complete ({len(sh_results)} accounts found).")
                except Exception as e:
                    self.progress.emit(f"[X] Sherlock scan failed: {e}")

                # ---- DARK WEB ----
                darkweb_start = datetime.utcnow()
                try:
                    self.progress.emit("🌐 Running Dark Web scan...")
    
                    # Import new comprehensive dark web checker
                    from modules.dark_web_checker import check_dark_web
    
                    # Get comprehensive dark web data
                    dark_data = check_dark_web(identifier, id_type)
                    all_scraped['dark_web'] = dark_data
    
                    # Save findings to database
                    if dark_data and dark_data.get('findings'):
                        for finding in dark_data['findings']:
                            self._add_finding(
                                suspect_id,
                                finding.get('type', 'dark_web_mention'),
                                finding.get('description', finding.get('title', 'N/A'))[:500],  # Truncate long descriptions
                                source_url=finding.get('url', ''),
                                source_name=finding.get('source', 'Dark Web'),
                                confidence=finding.get('confidence', 'low'),
                                custom_timestamp=darkweb_start
                            )
                        self.progress.emit(f"✓ Dark Web: {len(dark_data['findings'])} findings")
                    else:
                        self.progress.emit("✓ Dark Web: No mentions found")
        
                except Exception as e:
                    self.progress.emit(f"✗ Dark Web scan failed: {e}")
                    all_scraped['dark_web'] = {'findings': [], 'error': str(e)}

        except Exception as e:
            self.progress.emit(f"[X] Worker fatal error: {e}")
        finally:
            self.progress.emit("\n--- ALL SCANS COMPLETE ---")
            self.results_ready.emit(all_scraped)
            self.finished.emit()

    # ============ AUTO-DISCOVERY METHODS (NEW) ============
    
    def _extract_discovered_entities(self, suspect_id: int, identifier: str) -> list:
        """
        Extract new entities from findings for potential auto-scanning
        Returns list of tuples: (entity_type, entity_value, source)
        """
        discovered = set()
        
        db = SessionLocal()
        try:
            # Get high/medium confidence findings
            findings = db.query(Finding).filter(
                Finding.suspect_id == suspect_id,
                Finding.confidence.in_(['high', 'medium'])
            ).all()
            
            for finding in findings:
                value = finding.value or ""
                if len(value) < 3:
                    continue
                
                source_info = f"{finding.source_name} - {finding.type}"
                
                # Extract @usernames
                usernames = re.findall(r'@(\w{3,20})', value)
                for username in usernames:
                    if username.lower() != identifier.lower():
                        discovered.add(('username', username, source_info))
                
                # Extract emails
                emails = re.findall(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b', value)
                for email in emails:
                    if email.lower() != identifier.lower():
                        discovered.add(('email', email, source_info))
                
                # Extract phone numbers
                phones = re.findall(r'\+?\d{10,15}', value)
                for phone in phones:
                    if phone != identifier:
                        discovered.add(('phone', phone, source_info))
                
                # Extract domains (simple)
                domains = re.findall(r'\b([a-z0-9-]+\.[a-z]{2,})\b', value.lower())
                for domain in domains:
                    if domain != identifier and not domain.endswith(('.png', '.jpg', '.gif', '.mp4')):
                        discovered.add(('domain', domain, source_info))
            
            return list(discovered)[:10]  # Limit to top 10
            
        finally:
            db.close()
    
    def run_scans_with_discovery(self, identifier: str, enable_auto_scan: bool = True, max_discovered: int = 3):
        """
        Enhanced scan with auto-discovery
        
        Args:
            identifier: Target to scan
            enable_auto_scan: Enable automatic scanning of discovered entities
            max_discovered: Maximum number of discovered entities to auto-scan (default: 3)
        """
        # Run main scan first
        self.run_scans(identifier)
        
        # Get suspect_id from database
        db = SessionLocal()
        try:
            suspect = db.query(Suspect).filter(
                Suspect.input_value == identifier
            ).order_by(Suspect.id.desc()).first()
            
            if not suspect:
                self.progress.emit("[!] Could not find suspect record for auto-discovery")
                return
            
            suspect_id = suspect.id
            
            # Extract discovered entities
            if enable_auto_scan:
                self.progress.emit("\n[🔍] Analyzing findings for related entities...")
                discovered = self._extract_discovered_entities(suspect_id, identifier)
                
                if discovered:
                    self.progress.emit(f"[🔍] Found {len(discovered)} potential entities")
                    
                    # Limit to max_discovered
                    to_scan = discovered[:max_discovered]
                    
                    if to_scan:
                        self.progress.emit(f"[→] Auto-scanning top {len(to_scan)} discovered entities...\n")
                        
                        for i, (entity_type, entity_value, source) in enumerate(to_scan, 1):
                            self.progress.emit(f"[{i}/{len(to_scan)}] Auto-scan: {entity_type} = {entity_value}")
                            self.progress.emit(f"    Discovered from: {source}")
                            
                            # Create child suspect with relationship
                            child_id = self._create_suspect(
                                entity_type,
                                entity_value,
                                discovered_from=suspect_id,  # Link to parent
                                depth=1  # One level deep
                            )
                            
                            self.progress.emit(f"    [+] Created child suspect ID: {child_id}")
                            
                            # Run scan for discovered entity (without further auto-discovery)
                            self._run_single_scan(child_id, entity_type, entity_value)
                            
                            self.progress.emit(f"    [✓] Auto-scan complete for {entity_value}\n")
                    
                    self.progress.emit("[✅] All auto-discovery scans complete!")
                else:
                    self.progress.emit("[ℹ️] No related entities discovered")
        
        finally:
            db.close()
    
    def _run_single_scan(self, suspect_id: int, id_type: str, identifier: str):
        """
        Run quick scan for a single target (used by auto-discovery)
        Lighter than full scan to save time
        
        Args:
            suspect_id: Pre-created suspect ID
            id_type: Type of identifier (username/email/phone/domain)
            identifier: The actual value to scan
        """
        timestamp = datetime.utcnow()
        
        try:
            if id_type == "username":
                # Quick username scan (Twitter + Sherlock only)
                try:
                    tw = scrape_twitter_profile(identifier)
                    if tw.get("display_name"):
                        self._add_finding(suspect_id, "twitter_display_name", tw["display_name"],
                                        source_url=f"https://twitter.com/{identifier}",
                                        source_name="Twitter", confidence="high",
                                        custom_timestamp=timestamp)
                    if tw.get("bio"):
                        self._add_finding(suspect_id, "twitter_bio", tw["bio"][:200],
                                        source_url=f"https://twitter.com/{identifier}",
                                        source_name="Twitter", confidence="high",
                                        custom_timestamp=timestamp)
                except:
                    pass
                
                try:
                    sh_results = run_sherlock(identifier)
                    for acc in sh_results[:20]:  # Limit to 20
                        self._add_finding(suspect_id, "username_presence", acc.get("platform", ""),
                                        source_url=acc.get("profile_url", ""),
                                        source_name="Sherlock", confidence="medium",
                                        custom_timestamp=timestamp)
                except:
                    pass
            
            elif id_type == "email":
                try:
                    from config.settings import HIBP_API_KEY
                    profiler = EmailProfiler(hibp_api_key=HIBP_API_KEY if HIBP_API_KEY else None)
                    em = profiler.profile_email(identifier)
                    
                    # Save top breaches only
                    breaches = em.get('breaches', {})
                    if breaches.get('success') and breaches.get('count', 0) > 0:
                        for breach in breaches.get('breaches', [])[:5]:  # Top 5 for auto-scan
                            self._add_finding(
                                suspect_id, "data_breach",
                                f"{breach.get('name')} - {breach.get('title', 'N/A')}",
                                source_name="HIBP", confidence="high",
                                extra=breach, custom_timestamp=timestamp
                            )
                except:
                    pass
            
            elif id_type == "phone":
                try:
                    ph = profile_phone(identifier)
                    norm = ph.get("normalized", {})
                    if norm.get("country_code"):
                        self._add_finding(suspect_id, "phone_country", norm["country_code"],
                                        source_name="Normalization", confidence="high",
                                        custom_timestamp=timestamp)
                    if norm.get("local"):
                        self._add_finding(suspect_id, "phone_local", norm["local"],
                                        source_name="Normalization", confidence="high",
                                        custom_timestamp=timestamp)
                except:
                    pass
            
            elif id_type == "domain":
                try:
                    from config.settings import HIBP_API_KEY
                    profiler = EmailProfiler(hibp_api_key=HIBP_API_KEY if HIBP_API_KEY else None)
                    dm = profiler.profile_email(f"test@{identifier}")
                    
                    whois_info = dm.get('whois', {})
                    if whois_info.get('success'):
                        if whois_info.get('registrar'):
                            self._add_finding(suspect_id, "domain_registrar", whois_info['registrar'],
                                            source_name="WHOIS", custom_timestamp=timestamp)
                        if whois_info.get('creation_date') and whois_info['creation_date'] != 'Unknown':
                            self._add_finding(suspect_id, "domain_created", str(whois_info['creation_date']),
                                            source_name="WHOIS", custom_timestamp=timestamp)
                    
                    mx_records = dm.get('mx_records', {})
                    if mx_records.get('valid'):
                        for mx in mx_records.get('mx_servers', [])[:5]:
                            self._add_finding(suspect_id, "mail_server", mx,
                                            source_name="DNS", custom_timestamp=timestamp)
                except:
                    pass
        
        except Exception as e:
            self.progress.emit(f"    [!] Auto-scan error: {e}")
