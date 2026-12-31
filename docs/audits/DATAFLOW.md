# Trust boundaries
```mermaid
flowchart TD
 A[Legacy visible and hidden text] --> B[Instant rules and console]
 B --> C[Worker]
 C --> D[Render and Flask]
 C --> E[Firebase URL query and write attempt]
 B --> F[Local lastAnalysis]
 F --> G[Feedback URL]
 G --> H[Firestore]
 H --> I[Review and training collection]
 J[New manual input] --> K[Local ephemeral scoring]
 K --> L[Fixed explanation]
```
Legacy sync stores toggles. Remote retention, backups, logs and deployed rules unknown. No evidence of automatic training from the collection.
