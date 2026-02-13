# scripts/smoke_websearch.py
from app.services.search import web_search

print("Testing web_search('example email') with k=3 ...")
print(web_search("demo@example.com", k=3))
