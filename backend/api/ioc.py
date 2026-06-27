from fastapi import APIRouter, Depends, HTTPException, UploadFile, File, Form, status
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session
from pydantic import BaseModel
from typing import List, Optional, Dict, Any
import os
import shutil
from datetime import datetime

from backend.database.session import get_db
from backend.database.models import IOCRecord, AnalystNote, Attachment, SearchHistory
from backend.api.auth import get_current_user, User
from backend.services.ioc_detector import detect_ioc_type, refang_ioc
from backend.intelligence.threat_feeds import gather_all_threat_intelligence
from backend.services.confidence_score import calculate_ioc_score
from backend.services.relationship_graph import build_relationship_graph
from backend.services.similarity_finder import find_similar_iocs
from backend.ai.narrative_generator import generate_ai_narrative
from backend.reports.pdf_report import generate_ioc_pdf

router = APIRouter(prefix="/api/ioc", tags=["Indicators of Compromise"])

# Upload directory configuration
UPLOAD_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "uploads"))
REPORTS_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "reports"))
os.makedirs(UPLOAD_DIR, exist_ok=True)
os.makedirs(REPORTS_DIR, exist_ok=True)

# Pydantic Schemas
class IOCAnalyzeRequest(BaseModel):
    value: str
    force_refresh: Optional[bool] = False

class NoteCreateRequest(BaseModel):
    content: str
    type: str  # comment, yara, sigma, log_snippet

# Helper function to compile full details response
def compile_ioc_detail(record: IOCRecord, db: Session) -> Dict[str, Any]:
    # Query similar items
    similar_items = find_similar_iocs(db, record.value, record.type)
    
    # Query notes
    notes = db.query(AnalystNote).filter(AnalystNote.ioc_id == record.id).order_by(AnalystNote.created_at.desc()).all()
    
    # Compile relationship graph
    graph = build_relationship_graph(record.normalized_data or {})
    
    # Check if there are attachments
    attachments = db.query(Attachment).filter(Attachment.ioc_id == record.id).all()
    
    notes_list = []
    for note in notes:
        note_attachments = [
            {"id": a.id, "filename": a.filename, "file_type": a.file_type, "file_size": a.file_size}
            for a in attachments if a.note_id == note.id
        ]
        notes_list.append({
            "id": note.id,
            "content": note.content,
            "type": note.type,
            "created_at": note.created_at.strftime("%Y-%m-%d %H:%M:%S"),
            "author": note.author.username if note.author else "System",
            "attachments": note_attachments
        })

    return {
        "id": record.id,
        "value": record.value,
        "type": record.type,
        "risk_score": record.risk_score,
        "risk_level": record.risk_level,
        "status": record.status,
        "is_favorite": record.is_favorite,
        "tags": [t.strip() for t in record.tags.split(",") if t.strip()] if record.tags else [],
        "created_at": record.created_at.strftime("%Y-%m-%d %H:%M:%S"),
        "updated_at": record.updated_at.strftime("%Y-%m-%d %H:%M:%S"),
        "normalized_data": record.normalized_data,
        "ai_summary": record.ai_summary,
        "similar_iocs": similar_items,
        "notes": notes_list,
        "relationship_graph": graph
    }

# Endpoints
@router.post("/analyze", status_code=status.HTTP_200_OK)
async def analyze_ioc(req: IOCAnalyzeRequest, db: Session = Depends(get_db), current_user: Optional[User] = Depends(get_current_user)):
    raw_val = req.value.strip()
    if not raw_val:
        raise HTTPException(status_code=400, detail="IOC value cannot be empty")
        
    # Auto-detect type
    ioc_type, refanged_value = detect_ioc_type(raw_val)
    if not ioc_type:
        raise HTTPException(status_code=400, detail=f"Unsupported or unrecognizable IOC format for: '{raw_val}'")
        
    # Check for duplicate
    existing_record = db.query(IOCRecord).filter(IOCRecord.value == refanged_value).first()
    
    # Save search history
    history_entry = SearchHistory(
        value=refanged_value,
        type=ioc_type,
        user_id=current_user.id if current_user else None
    )
    db.add(history_entry)
    db.commit()
    
    if existing_record and not req.force_refresh:
        # Return existing analyzed data directly
        return {
            "duplicate": True,
            "message": "Indicator has already been analyzed. Loaded cached results.",
            "data": compile_ioc_detail(existing_record, db)
        }
        
    # Perform Multi-Source Intelligence query in parallel
    try:
        raw_intel, normalized_intel = await gather_all_threat_intelligence(refanged_value, ioc_type)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to gather threat intelligence: {str(e)}")

    # Calculate Confidence/Risk Score
    score, risk_level, breakdown = calculate_ioc_score(normalized_intel)
    
    # Inject breakdown details back into normalized data for UI presentation
    normalized_intel["risk_breakdown"] = breakdown
    
    # Map Tags (e.g. from OTX or URLHaus)
    tags_set = set()
    # Pull tags from VT
    vt_tags = normalized_intel.get("virustotal", {}).get("tags", [])
    if vt_tags:
        tags_set.update(vt_tags[:3])
    # Pull tags from URLHaus
    if normalized_intel.get("urlhaus", {}).get("is_listed"):
        tags_set.add("Malware")
    # Pull tags from OTX pulses
    pulses = normalized_intel.get("otx", {}).get("pulses", [])
    for p in pulses[:2]:
        p_tags = p.get("tags", [])
        if p_tags:
            tags_set.update(p_tags[:2])
            
    # Always tag the risk level
    tags_set.add(risk_level)
    
    # Capitalize tags
    tags_str = ",".join([t.capitalize() for t in tags_set if t])

    # Generate AI Threat Explanation narrative
    ai_narrative = await generate_ai_narrative(normalized_intel, score, risk_level)

    # Save to Database
    if existing_record:
        existing_record.type = ioc_type
        existing_record.risk_score = score
        existing_record.risk_level = risk_level
        existing_record.tags = tags_str
        existing_record.raw_data = raw_intel
        existing_record.normalized_data = normalized_intel
        existing_record.ai_summary = ai_narrative
        existing_record.updated_at = datetime.utcnow()
        db.commit()
        db.refresh(existing_record)
        record = existing_record
    else:
        record = IOCRecord(
            value=refanged_value,
            type=ioc_type,
            risk_score=score,
            risk_level=risk_level,
            tags=tags_str,
            raw_data=raw_intel,
            normalized_data=normalized_intel,
            ai_summary=ai_narrative
        )
        db.add(record)
        db.commit()
        db.refresh(record)

    return {
        "duplicate": False,
        "message": "Analysis completed successfully.",
        "data": compile_ioc_detail(record, db)
    }

@router.get("/list")
def list_iocs(
    type_filter: Optional[str] = None,
    risk_filter: Optional[str] = None,
    favorite_filter: Optional[bool] = None,
    search: Optional[str] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    query = db.query(IOCRecord)
    
    if type_filter:
        query = query.filter(IOCRecord.type == type_filter)
    if risk_filter:
        query = query.filter(IOCRecord.risk_level == risk_filter)
    if favorite_filter is not None:
        query = query.filter(IOCRecord.is_favorite == favorite_filter)
    if search:
        query = query.filter(IOCRecord.value.contains(search.strip()) | IOCRecord.tags.contains(search.strip()))
        
    records = query.order_by(IOCRecord.updated_at.desc()).all()
    
    return [
        {
            "id": r.id,
            "value": r.value,
            "type": r.type,
            "risk_score": r.risk_score,
            "risk_level": r.risk_level,
            "is_favorite": r.is_favorite,
            "tags": [t.strip() for t in r.tags.split(",") if t.strip()] if r.tags else [],
            "created_at": r.created_at.strftime("%Y-%m-%d %H:%M:%S"),
            "updated_at": r.updated_at.strftime("%Y-%m-%d %H:%M:%S")
        } for r in records
    ]

@router.get("/{ioc_id}")
def get_ioc_detail(ioc_id: int, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    record = db.query(IOCRecord).filter(IOCRecord.id == ioc_id).first()
    if not record:
        raise HTTPException(status_code=404, detail="IOC Record not found")
    return compile_ioc_detail(record, db)

@router.delete("/{ioc_id}")
def delete_ioc(ioc_id: int, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    record = db.query(IOCRecord).filter(IOCRecord.id == ioc_id).first()
    if not record:
        raise HTTPException(status_code=404, detail="IOC Record not found")
    db.delete(record)
    db.commit()
    return {"status": "success", "message": f"Deleted IOC investigation {ioc_id}"}

@router.post("/{ioc_id}/favorite")
def toggle_favorite(ioc_id: int, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    record = db.query(IOCRecord).filter(IOCRecord.id == ioc_id).first()
    if not record:
        raise HTTPException(status_code=404, detail="IOC Record not found")
    record.is_favorite = not record.is_favorite
    db.commit()
    return {"id": record.id, "is_favorite": record.is_favorite}

@router.post("/{ioc_id}/notes")
def add_analyst_note(
    ioc_id: int,
    req: NoteCreateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    record = db.query(IOCRecord).filter(IOCRecord.id == ioc_id).first()
    if not record:
        raise HTTPException(status_code=404, detail="IOC Record not found")
        
    note = AnalystNote(
        ioc_id=ioc_id,
        user_id=current_user.id,
        content=req.content,
        type=req.type
    )
    db.add(note)
    db.commit()
    db.refresh(note)
    
    return {
        "id": note.id,
        "content": note.content,
        "type": note.type,
        "created_at": note.created_at.strftime("%Y-%m-%d %H:%M:%S"),
        "author": current_user.username
    }

@router.post("/{ioc_id}/attachments")
async def add_attachment(
    ioc_id: int,
    file: UploadFile = File(...),
    note_id: Optional[int] = Form(None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    record = db.query(IOCRecord).filter(IOCRecord.id == ioc_id).first()
    if not record:
        raise HTTPException(status_code=404, detail="IOC Record not found")
        
    # Check if directory exist
    ioc_upload_dir = os.path.join(UPLOAD_DIR, str(ioc_id))
    os.makedirs(ioc_upload_dir, exist_ok=True)
    
    # Save file to disk
    file_path = os.path.join(ioc_upload_dir, file.filename)
    with open(file_path, "wb") as buffer:
        shutil.copyfileobj(file.file, buffer)
        
    # Read size
    file_size = os.path.getsize(file_path)
    
    # Create database entry
    attachment = Attachment(
        ioc_id=ioc_id,
        note_id=note_id,
        filename=file.filename,
        filepath=file_path,
        file_type=file.filename.split(".")[-1].lower() if "." in file.filename else "unknown",
        file_size=file_size
    )
    db.add(attachment)
    db.commit()
    db.refresh(attachment)
    
    return {
        "id": attachment.id,
        "filename": attachment.filename,
        "file_type": attachment.file_type,
        "file_size": attachment.file_size
    }

@router.get("/{ioc_id}/pdf")
def download_pdf_report(ioc_id: int, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    record = db.query(IOCRecord).filter(IOCRecord.id == ioc_id).first()
    if not record:
        raise HTTPException(status_code=404, detail="IOC Record not found")
        
    # Query all associated notes
    notes = db.query(AnalystNote).filter(AnalystNote.ioc_id == record.id).all()
    
    pdf_filename = f"AITCIP_Report_{record.type}_{record.id}.pdf"
    pdf_path = os.path.join(REPORTS_DIR, pdf_filename)
    
    # Generate the PDF file
    generate_ioc_pdf(record, notes, pdf_path)
    
    if not os.path.exists(pdf_path):
        raise HTTPException(status_code=500, detail="PDF generation failed")
        
    return FileResponse(pdf_path, media_type="application/pdf", filename=pdf_filename)

@router.post("/batch")
async def batch_upload_iocs(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    content = await file.read()
    text = content.decode("utf-8")
    
    # Parse potential IOC lines (IP, hash, domains, urls, emails)
    # Simple regex scanner over lines
    lines = text.splitlines()
    found_iocs = []
    
    for line in lines:
        line_clean = line.strip().strip(",;\"'")
        if not line_clean or len(line_clean) < 3 or line_clean.startswith("#"):
            continue
            
        # Detect if it matches any pattern
        ioc_type, refanged = detect_ioc_type(line_clean)
        if ioc_type:
            found_iocs.append((refanged, ioc_type))
            
    # Deduplicate within batch
    found_iocs = list(set(found_iocs))
    
    # Schedule quick insertion/analysis. To prevent timeout, we can insert them with pending status
    # or resolve them fast (if simulation is active). Since we have simulation, we can resolve them.
    # Let's limit batch processing in a single call to 20 for responsiveness
    batch_results = []
    for val, type_name in found_iocs[:25]:
        # Check if already exists
        exist = db.query(IOCRecord).filter(IOCRecord.value == val).first()
        if exist:
            batch_results.append({
                "value": val,
                "type": type_name,
                "status": "cached",
                "risk_score": exist.risk_score,
                "risk_level": exist.risk_level
            })
            continue
            
        # Create a pending or quick-scanned item
        # Since it runs simulated, we can query it quickly in-line
        try:
            raw_intel, normalized_intel = await gather_all_threat_intelligence(val, type_name)
            score, risk_level, breakdown = calculate_ioc_score(normalized_intel)
            normalized_intel["risk_breakdown"] = breakdown
            
            tags_set = {risk_level}
            if normalized_intel.get("virustotal", {}).get("tags"):
                tags_set.update(normalized_intel["virustotal"]["tags"][:2])
            tags_str = ",".join([t.capitalize() for t in tags_set if t])
            
            ai_narrative = await generate_ai_narrative(normalized_intel, score, risk_level)
            
            record = IOCRecord(
                value=val,
                type=type_name,
                risk_score=score,
                risk_level=risk_level,
                tags=tags_str,
                raw_data=raw_intel,
                normalized_data=normalized_intel,
                ai_summary=ai_narrative
            )
            db.add(record)
            db.commit()
            
            batch_results.append({
                "value": val,
                "type": type_name,
                "status": "analyzed",
                "risk_score": score,
                "risk_level": risk_level
            })
        except Exception:
            batch_results.append({
                "value": val,
                "type": type_name,
                "status": "error",
                "risk_score": 0.0,
                "risk_level": "Info"
            })
            
    return {
        "total_parsed": len(found_iocs),
        "total_processed": len(batch_results),
        "items": batch_results
    }
