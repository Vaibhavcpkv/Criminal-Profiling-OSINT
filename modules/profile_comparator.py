"""
Profile Comparator Module
Compare two suspect profiles side-by-side to identify similarities and differences
"""

from typing import Dict, List, Tuple
from app.db import SessionLocal
from app.models import Suspect, Finding

def compare_profiles(suspect_id_1: int, suspect_id_2: int) -> Dict:
    """
    Compare two suspect profiles
    
    Args:
        suspect_id_1: First suspect ID
        suspect_id_2: Second suspect ID
        
    Returns:
        Dictionary containing comparison results
    """
    
    db = SessionLocal()
    try:
        # Get both suspects
        suspect1 = db.query(Suspect).filter(Suspect.id == suspect_id_1).first()
        suspect2 = db.query(Suspect).filter(Suspect.id == suspect_id_2).first()
        
        if not suspect1 or not suspect2:
            raise ValueError("One or both suspects not found")
        
        # Get findings for both
        findings1 = db.query(Finding).filter(Finding.suspect_id == suspect_id_1).all()
        findings2 = db.query(Finding).filter(Finding.suspect_id == suspect_id_2).all()
        
        # Build comparison
        comparison = {
            'suspect1': {
                'id': suspect1.id,
                'input_type': suspect1.input_type,
                'input_value': suspect1.input_value,
                'findings_count': len(findings1),
                'findings': findings1,
                'sources': list(set([f.source_name for f in findings1])),
                'high_confidence_count': len([f for f in findings1 if f.confidence == 'high']),
            },
            'suspect2': {
                'id': suspect2.id,
                'input_type': suspect2.input_type,
                'input_value': suspect2.input_value,
                'findings_count': len(findings2),
                'findings': findings2,
                'sources': list(set([f.source_name for f in findings2])),
                'high_confidence_count': len([f for f in findings2 if f.confidence == 'high']),
            },
            'similarities': [],
            'differences': [],
            'common_sources': [],
            'unique_to_1': [],
            'unique_to_2': []
        }
        
        # Find common sources
        sources1 = set(comparison['suspect1']['sources'])
        sources2 = set(comparison['suspect2']['sources'])
        comparison['common_sources'] = list(sources1.intersection(sources2))
        comparison['unique_to_1'] = list(sources1 - sources2)
        comparison['unique_to_2'] = list(sources2 - sources1)
        
        # Find value similarities
        values1 = set([f.value.lower().strip() for f in findings1])
        values2 = set([f.value.lower().strip() for f in findings2])
        common_values = values1.intersection(values2)
        
        if common_values:
            comparison['similarities'].append({
                'type': 'Common Content',
                'details': f"Found {len(common_values)} matching values across profiles"
            })
        
        # Check for location matches
        locations1 = [f.value for f in findings1 if 'location' in f.type.lower()]
        locations2 = [f.value for f in findings2 if 'location' in f.type.lower()]
        
        common_locations = set([loc.lower() for loc in locations1]).intersection(
            set([loc.lower() for loc in locations2])
        )
        
        if common_locations:
            comparison['similarities'].append({
                'type': 'Location Match',
                'details': f"Common locations: {', '.join(common_locations)}"
            })
        
        # Check for username patterns
        if suspect1.input_type == 'username' and suspect2.input_type == 'username':
            # Simple similarity check
            username1 = suspect1.input_value.lower()
            username2 = suspect2.input_value.lower()
            
            if username1 in username2 or username2 in username1:
                comparison['similarities'].append({
                    'type': 'Username Similarity',
                    'details': f"Usernames share common pattern"
                })
        
        # Differences
        if comparison['suspect1']['findings_count'] != comparison['suspect2']['findings_count']:
            diff = abs(comparison['suspect1']['findings_count'] - comparison['suspect2']['findings_count'])
            comparison['differences'].append({
                'type': 'Findings Count',
                'details': f"Difference of {diff} findings"
            })
        
        if comparison['suspect1']['input_type'] != comparison['suspect2']['input_type']:
            comparison['differences'].append({
                'type': 'Input Type',
                'details': f"Type 1: {comparison['suspect1']['input_type']}, Type 2: {comparison['suspect2']['input_type']}"
            })
        
        # Calculate similarity score (0-100)
        score = 0
        
        # Common sources (max 30 points)
        if sources1 and sources2:
            source_similarity = len(comparison['common_sources']) / max(len(sources1), len(sources2))
            score += source_similarity * 30
        
        # Common values (max 40 points)
        if values1 and values2:
            value_similarity = len(common_values) / max(len(values1), len(values2))
            score += value_similarity * 40
        
        # Same input type (10 points)
        if comparison['suspect1']['input_type'] == comparison['suspect2']['input_type']:
            score += 10
        
        # Similar findings count (20 points)
        if comparison['suspect1']['findings_count'] > 0 and comparison['suspect2']['findings_count'] > 0:
            count_diff = abs(comparison['suspect1']['findings_count'] - comparison['suspect2']['findings_count'])
            max_count = max(comparison['suspect1']['findings_count'], comparison['suspect2']['findings_count'])
            count_similarity = 1 - (count_diff / max_count)
            score += count_similarity * 20
        
        comparison['similarity_score'] = int(score)
        
        return comparison
        
    finally:
        db.close()


def get_comparison_summary(comparison: Dict) -> str:
    """Generate human-readable summary of comparison"""
    
    suspect1 = comparison['suspect1']
    suspect2 = comparison['suspect2']
    score = comparison['similarity_score']
    
    summary = []
    summary.append(f"Comparing: {suspect1['input_value']} vs {suspect2['input_value']}")
    summary.append(f"Similarity Score: {score}/100")
    summary.append("")
    
    # Interpretation
    if score >= 70:
        summary.append("🔴 HIGH SIMILARITY - Likely same person or closely related")
    elif score >= 40:
        summary.append("🟡 MODERATE SIMILARITY - Some connections found")
    else:
        summary.append("🟢 LOW SIMILARITY - Likely different individuals")
    
    summary.append("")
    summary.append(f"Findings: {suspect1['findings_count']} vs {suspect2['findings_count']}")
    summary.append(f"Common Sources: {len(comparison['common_sources'])}")
    summary.append(f"Similarities Found: {len(comparison['similarities'])}")
    summary.append(f"Differences Found: {len(comparison['differences'])}")
    
    return "\n".join(summary)


if __name__ == "__main__":
    # Test the comparator
    print("=== Profile Comparator Test ===")
    
    db = SessionLocal()
    suspects = db.query(Suspect).limit(2).all()
    db.close()
    
    if len(suspects) >= 2:
        result = compare_profiles(suspects[0].id, suspects[1].id)
        print(get_comparison_summary(result))
    else:
        print("Need at least 2 suspects in database to test comparison")
