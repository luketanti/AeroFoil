import logging

from app.constants import LIVE_SERVICE_TITLES
from app.db import db, TitleRequests, TitleRequestUsers, Titles, User, is_migration_needed, create_db_backup, get_alembic_cfg, command
from app.settings import load_settings
from sqlalchemy.orm import joinedload
from sqlalchemy import inspect


logger = logging.getLogger('main')

_title_request_users_available = None
_title_request_users_upgrade_attempted = False


def _maybe_auto_upgrade_for_title_request_users():
    global _title_request_users_upgrade_attempted
    if _title_request_users_upgrade_attempted:
        return
    _title_request_users_upgrade_attempted = True
    try:
        if is_migration_needed():
            create_db_backup()
            command.upgrade(get_alembic_cfg(), "head")
            logger.info("Applied automatic DB migration after missing title_request_users detection.")
    except Exception as exc:
        logger.warning("Automatic DB migration attempt failed: %s", exc)


def _has_title_request_users_table():
    global _title_request_users_available
    if _title_request_users_available is not None:
        return bool(_title_request_users_available)
    try:
        inspector = inspect(db.engine)
        _title_request_users_available = bool(inspector.has_table('title_request_users'))
        if not _title_request_users_available:
            _maybe_auto_upgrade_for_title_request_users()
            inspector = inspect(db.engine)
            _title_request_users_available = bool(inspector.has_table('title_request_users'))
    except Exception:
        _title_request_users_available = False
    return bool(_title_request_users_available)


def declines_live_service():
    try:
        cfg = (load_settings().get('downloads') or {}).get('request_downloads') or {}
    except Exception:
        cfg = {}
    return bool(cfg.get('decline_live_service', True))


def _is_admin_user(user_id):
    user = db.session.get(User, user_id) if user_id is not None else None
    return bool(getattr(user, 'admin_access', False))


def _reopen_request(req, user_id):
    if req.status == 'denied' and not _is_admin_user(user_id):
        return False, 'This title was declined.', req
    req.status = 'open'
    if _has_title_request_users_table() and not TitleRequestUsers.query.filter_by(user_id=user_id, request_id=req.id).first():
        db.session.add(TitleRequestUsers(user_id=user_id, request_id=req.id))
    db.session.commit()
    return True, 'Request reopened.', req


def create_title_request(user_id, title_id, title_name=None):
    title_id = (title_id or '').strip().upper()
    title_name = (title_name or '').strip() or None
    if not title_id:
        return False, 'Missing title_id.', None

    if Titles.query.filter_by(title_id=title_id, have_base=True).first() is not None:
        return False, 'Title is already in the library.', None

    if title_id in LIVE_SERVICE_TITLES and declines_live_service():
        return False, 'Online-only game: live-service titles are declined (Settings > Downloads).', None

    if not _has_title_request_users_table():
        existing = TitleRequests.query.filter_by(user_id=user_id, title_id=title_id, status='open').first()
        if existing is not None:
            return True, 'Request already exists.', existing
        req = TitleRequests(user_id=user_id, title_id=title_id, title_name=title_name, status='open')
        db.session.add(req)
        db.session.commit()
        return True, 'Request created.', req

    existing = TitleRequests.query.filter_by(title_id=title_id).order_by(TitleRequests.created_at.desc()).first()
    if existing is not None:
        if existing.status in ('closed', 'denied'):
            return _reopen_request(existing, user_id)
        if not TitleRequestUsers.query.filter_by(user_id=user_id, request_id=existing.id).first():
            db.session.add(TitleRequestUsers(user_id=user_id, request_id=existing.id))
            db.session.commit()
        return True, 'Request already exists.', existing

    req = TitleRequests(user_id=user_id, title_id=title_id, title_name=title_name, status='open')
    db.session.add(req)
    db.session.flush()
    db.session.add(TitleRequestUsers(user_id=user_id, request_id=req.id))
    db.session.commit()
    return True, 'Request created.', req


def is_request_approved(req):
    users = [getattr(link, 'user', None) for link in (getattr(req, 'request_users', None) or [])]
    users.append(getattr(req, 'user', None))
    return any(bool(getattr(user, 'admin_access', False)) for user in users if user is not None)


def get_approved_base_requests():
    owned = {row.title_id for row in db.session.query(Titles.title_id).filter(Titles.have_base.is_(True)).all()}
    query = TitleRequests.query.filter(TitleRequests.status == 'open').options(joinedload(TitleRequests.user))
    if _has_title_request_users_table():
        query = query.options(joinedload(TitleRequests.request_users).joinedload(TitleRequestUsers.user))
    out = []
    for req in query.order_by(TitleRequests.created_at.asc()).all():
        title_id = str(req.title_id or '').strip().upper()
        if title_id and title_id not in owned and is_request_approved(req):
            out.append((title_id, req.title_name))
    return out


def decline_open_requests(title_ids):
    title_ids = {str(title_id).strip().upper() for title_id in title_ids or []}
    if not title_ids:
        return []
    declined = TitleRequests.query.filter(TitleRequests.status == 'open', TitleRequests.title_id.in_(title_ids)).all()
    for req in declined:
        req.status = 'denied'
    if declined:
        db.session.commit()
    return [req.title_id for req in declined]


def close_requests(title_ids):
    title_ids = {str(title_id).strip().upper() for title_id in title_ids or []}
    if not title_ids:
        return []
    closed = TitleRequests.query.filter(TitleRequests.status == 'open', TitleRequests.title_id.in_(title_ids)).all()
    for req in closed:
        req.status = 'closed'
    if closed:
        db.session.commit()
    return [req.title_id for req in closed]


def request_states():
    """Latest request per title ID: {title_id: {'id', 'status', 'approved'}}."""
    query = TitleRequests.query.options(joinedload(TitleRequests.user))
    if _has_title_request_users_table():
        query = query.options(joinedload(TitleRequests.request_users).joinedload(TitleRequestUsers.user))
    out = {}
    for req in query.order_by(TitleRequests.created_at.asc(), TitleRequests.id.asc()).all():
        title_id = str(req.title_id or '').strip().upper()
        if title_id:
            out[title_id] = {'id': req.id, 'status': req.status, 'approved': is_request_approved(req)}
    return out


def list_requests(user_id=None, include_all=False, limit=500):
    q = TitleRequests.query
    has_relation_table = _has_title_request_users_table()
    if not include_all:
        if has_relation_table:
            q = (
                q.join(TitleRequestUsers, TitleRequestUsers.request_id == TitleRequests.id)
                .filter(TitleRequestUsers.user_id == user_id)
            )
        else:
            q = q.filter_by(user_id=user_id)
    else:
        q = q.options(joinedload(TitleRequests.user))
        if has_relation_table:
            q = q.options(joinedload(TitleRequests.request_users).joinedload(TitleRequestUsers.user))
    q = q.order_by(TitleRequests.created_at.desc())
    return (q.limit(limit) if limit else q).all()
