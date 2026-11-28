"""
Chat API — session management + streaming message endpoint with SSE.
Supports both OpenRouter LLM streaming and the built-in URL Scanner + Research Engine.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import uuid
from datetime import datetime
from typing import Any, AsyncIterator, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session

from app.db.database import get_db
from app.models.models import ChatMessage, ChatSession, UserSettings
from app.schemas.schemas import (
    ChatMessageCreate,
    ChatMessageResponse,
    ChatSessionCreate,
    ChatSessionResponse,
)
from app.services import chat_research, dns_lookup, openrouter
from app.services.encryption import decrypt

logger = logging.getLogger(__name__)

router = APIRouter()


def _get_api_key_and_model(db: Session):
    settings = db.query(UserSettings).filter(UserSettings.id == 1).first()
    model = (settings.openrouter_model if settings and settings.openrouter_model else "openai/gpt-4o-mini")
    if settings and settings.openrouter_api_key_encrypted:
        try:
            key = decrypt(settings.openrouter_api_key_encrypted)
            if key and key.strip():
                return key.strip(), model
        except Exception:
            pass
    env_key = os.environ.get("OPENROUTER_API_KEY", "").strip()
    if env_key:
        return env_key, model
    return None, model


@router.get("/status")
async def chat_status(db: Session = Depends(get_db)):
    """Report active AI engine mode and configured model."""
    api_key, model = _get_api_key_and_model(db)
    return {
        "openrouter_configured": bool(api_key),
        "mode": "openrouter" if api_key else "builtin_research",
        "model": model,
        "features": ["url_scanner", "ml_shap", "dns_whois", "http_probe", "web_research", "platform_guide"],
    }


# ── Session CRUD ──────────────────────────────────────────────────────────────

@router.post("/sessions", response_model=ChatSessionResponse)
async def create_session(req: ChatSessionCreate, db: Session = Depends(get_db)):
    session = ChatSession(
        id=str(uuid.uuid4()),
        title=req.title or "New conversation",
        created_at=datetime.utcnow(),
        updated_at=datetime.utcnow(),
    )
    db.add(session)
    db.commit()
    db.refresh(session)
    return session


@router.get("/sessions", response_model=List[ChatSessionResponse])
async def list_sessions(
    search: Optional[str] = None,
    db: Session = Depends(get_db),
):
    query = db.query(ChatSession).order_by(ChatSession.updated_at.desc())
    if search:
        query = query.filter(ChatSession.title.ilike(f"%{search}%"))
    return query.all()


@router.get("/sessions/{session_id}", response_model=List[ChatMessageResponse])
async def get_session_messages(session_id: str, db: Session = Depends(get_db)):
    session = db.query(ChatSession).filter(ChatSession.id == session_id).first()
    if not session:
        raise HTTPException(status_code=404, detail="Session not found")
    return (
        db.query(ChatMessage)
        .filter(ChatMessage.session_id == session_id)
        .order_by(ChatMessage.created_at.asc())
        .all()
    )


@router.delete("/sessions/{session_id}")
async def delete_session(session_id: str, db: Session = Depends(get_db)):
    session = db.query(ChatSession).filter(ChatSession.id == session_id).first()
    if not session:
        raise HTTPException(status_code=404, detail="Session not found")
    db.delete(session)
    db.commit()
    return {"ok": True}


@router.delete("/messages/{message_id}")
async def delete_message(message_id: int, db: Session = Depends(get_db)):
    msg = db.query(ChatMessage).filter(ChatMessage.id == message_id).first()
    if not msg:
        raise HTTPException(status_code=404, detail="Message not found")
    db.delete(msg)
    db.commit()
    return {"ok": True}


@router.patch("/sessions/{session_id}/title")
async def rename_session(session_id: str, body: dict, db: Session = Depends(get_db)):
    session = db.query(ChatSession).filter(ChatSession.id == session_id).first()
    if not session:
        raise HTTPException(status_code=404, detail="Session not found")
    session.title = body.get("title", session.title)
    session.updated_at = datetime.utcnow()
    db.commit()
    return {"ok": True}


# ── Message / Chat ─────────────────────────────────────────────────────────────

@router.post("/sessions/{session_id}/messages")
async def send_message(
    session_id: str,
    req: ChatMessageCreate,
    db: Session = Depends(get_db),
):
    """
    Send a message and stream back the assistant response via SSE.
    Automatically detects URLs/domains for full ML + DNS + WHOIS + HTTP + Web scanning,
    performs live web research for general questions, and works both with OpenRouter
    and via the built-in Research & Knowledge Synthesizer.
    """
    session = db.query(ChatSession).filter(ChatSession.id == session_id).first()
    if not session:
        raise HTTPException(status_code=404, detail="Session not found")

    api_key, model = _get_api_key_and_model(db)

    # Save user message
    user_msg = ChatMessage(
        session_id=session_id,
        role="user",
        content=req.content,
        created_at=datetime.utcnow(),
    )
    db.add(user_msg)

    if (not session.title or session.title in ("New conversation", "Untitled")) and req.content:
        session.title = req.content.strip()[:60]
    session.updated_at = datetime.utcnow()
    db.commit()

    # Fetch latest 30 messages chronologically for context window
    latest_rows = (
        db.query(ChatMessage)
        .filter(ChatMessage.session_id == session_id)
        .order_by(ChatMessage.created_at.desc())
        .limit(30)
        .all()
    )
    history = list(reversed(latest_rows))
    messages = [{"role": m.role, "content": m.content} for m in history]

    platform_ctx = chat_research.get_platform_context(db, page_context=req.page_context)
    target = chat_research.extract_target_from_message(req.content)

    async def event_generator() -> AsyncIterator[str]:
        full_response_parts: List[str] = []
        scan_data: Optional[Dict[str, Any]] = None
        research_data: Optional[Dict[str, Any]] = None
        engine_mode = "openrouter" if api_key else "builtin_research"

        db_local = next(get_db())
        try:
            # Step 1: Run live scan or live web research
            if target:
                target_label = target["raw_input"]
                yield f"data: {json.dumps({'status': f'Scanning {target_label} (ML + DNS + WHOIS + HTTP)...'})}\n\n"
                try:
                    scan_data = await chat_research.scan_url_or_domain(target, db_local, save_to_history=True)
                except Exception as e:
                    logger.warning(f"URL scan failed: {e}")
            else:
                q_lower = req.content.lower().strip()
                is_short_greeting = q_lower in {"hi", "hello", "hey", "thanks", "thank you"}
                if not is_short_greeting and len(q_lower) > 3:
                    yield f"data: {json.dumps({'status': 'Researching platform & live web sources...'})}\n\n"
                    try:
                        research_data = await dns_lookup.web_research(req.content, max_results=5)
                    except Exception as e:
                        logger.warning(f"Web research failed: {e}")

            # Step 2: Stream from OpenRouter if configured, else built-in unlimited synthesizer
            used_fallback = False
            if api_key:
                yield f"data: {json.dumps({'status': f'Generating response ({model})...'})}\n\n"
                try:
                    async for chunk in openrouter.stream_chat_completion(
                        api_key=api_key,
                        model=model,
                        messages=messages,
                        scan_data=scan_data,
                        research_data=research_data,
                        platform_ctx=platform_ctx,
                    ):
                        full_response_parts.append(chunk)
                        yield f"data: {json.dumps({'chunk': chunk})}\n\n"
                except Exception as e:
                    logger.warning(f"OpenRouter streaming error, falling back to built-in research engine: {e}")
                    used_fallback = True
                    engine_mode = "builtin_research_fallback"
                    notice = f"> *OpenRouter unavailable ({str(e)}). Switched to DNS Shield Built-in Research Engine.*\n\n"
                    full_response_parts.append(notice)
                    yield f"data: {json.dumps({'chunk': notice})}\n\n"

            if not api_key or used_fallback:
                synthesized = chat_research.build_local_unlimited_response(
                    user_message=req.content,
                    scan_data=scan_data,
                    research_data=research_data,
                    platform_ctx=platform_ctx,
                )
                # Stream smoothly in line/paragraph chunks
                for line in synthesized.splitlines(keepends=True):
                    full_response_parts.append(line)
                    yield f"data: {json.dumps({'chunk': line})}\n\n"
                    await asyncio.sleep(0.01)

            full_text = "".join(full_response_parts)
            research_links = (research_data or {}).get("results") if research_data else None
            metadata = chat_research.build_scan_metadata(
                scan_data=scan_data,
                research_results=research_links,
                engine_mode=engine_mode,
            )

            assistant_msg = ChatMessage(
                session_id=session_id,
                role="assistant",
                content=full_text,
                metadata_json=metadata,
                created_at=datetime.utcnow(),
            )
            db_local.add(assistant_msg)
            db_local.commit()

            yield f"data: {json.dumps({'done': True, 'metadata': metadata})}\n\n"
        finally:
            db_local.close()

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
        },
    )
