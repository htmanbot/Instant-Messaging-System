"""
Timezone utility functions for Hong Kong Time (HKT) support.
All timestamps in the system use HKT (UTC+8).
"""

from datetime import datetime, timezone, timedelta
import pytz

# Hong Kong timezone
HKT = pytz.timezone('Asia/Hong_Kong')


def get_hkt_now():
    """Get current datetime in Hong Kong Time (UTC+8).
    
    Returns:
        datetime: Current time in HKT (timezone-aware)
    """
    return datetime.now(HKT)


def get_hkt_utc_now():
    """Get current UTC datetime converted to HKT aware datetime.
    
    This is useful for consistency with existing UTC-based code.
    Returns the current UTC time but marks it as HKT timezone.
    
    Returns:
        datetime: Current time as HKT-aware datetime
    """
    # Get UTC now and convert to HKT
    utc_now = datetime.now(timezone.utc)
    hkt_now = utc_now.astimezone(HKT)
    return hkt_now


def to_hkt(dt):
    """Convert a naive or UTC datetime to HKT.
    
    Args:
        dt: datetime object (naive or UTC-aware)
        
    Returns:
        datetime: Converted HKT-aware datetime
    """
    if dt is None:
        return None
    
    if dt.tzinfo is None:
        # Assume UTC if naive
        dt = dt.replace(tzinfo=timezone.utc)
    
    return dt.astimezone(HKT)


def remove_tzinfo(dt):
    """Remove timezone info from datetime (convert to naive).
    
    Useful for MongoDB storage of naive datetimes.
    
    Args:
        dt: datetime object
        
    Returns:
        datetime: Naive datetime (without timezone info)
    """
    if dt is None:
        return None
    return dt.replace(tzinfo=None)


def get_hkt_naive():
    """Get current HKT as naive datetime (without timezone info).
    
    This is the recommended method for storing timestamps in MongoDB.
    MongoDB prefers naive datetimes, and we handle the timezone conversion here.
    
    Returns:
        datetime: Current time in HKT as naive datetime
    """
    hkt_now = get_hkt_now()
    return remove_tzinfo(hkt_now)
