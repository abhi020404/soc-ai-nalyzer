from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from typing import Dict, Any, List
from sqlalchemy import func

from backend.database.session import get_db
from backend.database.models import IOCRecord, SearchHistory
from backend.api.auth import get_current_user, User
from backend.intelligence.threat_feeds import feed_health_status

router = APIRouter(prefix="/api/dashboard", tags=["Dashboard"])

@router.get("/stats")
def get_dashboard_stats(db: Session = Depends(get_db), current_user: User = Depends(get_current_user)) -> Dict[str, Any]:
    # 1. Basic numbers
    total_iocs = db.query(IOCRecord).count()
    
    avg_score = db.query(func.avg(IOCRecord.risk_score)).scalar() or 0.0
    avg_score = round(float(avg_score), 1)
    
    favorite_count = db.query(IOCRecord).filter(IOCRecord.is_favorite == True).count()
    
    # 2. Split by Risk Level
    risk_counts = db.query(IOCRecord.risk_level, func.count(IOCRecord.id)).group_by(IOCRecord.risk_level).all()
    risk_split = {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0,
        "Info": 0
    }
    for r_lvl, cnt in risk_counts:
        if r_lvl in risk_split:
            risk_split[r_lvl] = cnt
            
    # 3. Split by IOC Type
    type_counts = db.query(IOCRecord.type, func.count(IOCRecord.id)).group_by(IOCRecord.type).all()
    type_split = {}
    for t_name, cnt in type_counts:
        type_split[t_name] = cnt

    # 4. Recent Investigations
    recent_records = db.query(IOCRecord).order_by(IOCRecord.updated_at.desc()).limit(5).all()
    recent_list = [
        {
            "id": r.id,
            "value": r.value,
            "type": r.type,
            "risk_score": r.risk_score,
            "risk_level": r.risk_level,
            "updated_at": r.updated_at.strftime("%Y-%m-%d %H:%M:%S")
        } for r in recent_records
    ]

    # 5. History Trend (Count by Day - Last 7 Days)
    # Simple SQLite grouping by date
    # In SQLite, strftime('%Y-%m-%d', created_at) splits by day
    history_trend = []
    try:
        trend_query = db.query(
            func.strftime("%Y-%m-%d", IOCRecord.created_at).label("day"),
            func.count(IOCRecord.id).label("count")
        ).group_by("day").order_by("day").limit(7).all()
        
        history_trend = [{"date": t.day, "count": t.count} for t in trend_query]
    except Exception:
        # Fallback if standard string formatting varies
        pass

    return {
        "total_investigations": total_iocs,
        "average_risk_score": avg_score,
        "favorites_count": favorite_count,
        "risk_distribution": risk_split,
        "type_distribution": type_split,
        "recent_investigations": recent_list,
        "history_trend": history_trend,
        "feed_health": feed_health_status
    }

@router.get("/feeds")
def get_feed_health_details(current_user: User = Depends(get_current_user)) -> Dict[str, Any]:
    """Returns the live threat feed statuses and metrics."""
    return feed_health_status
