> Pipedex SRS v0.1 (Draft) · [↑ SRS index](../SRS.md) · [← previous](11-data-model.md) · [next →](13-acceptance-criteria.md)

## 6. Key Processing Rules

1. **Run order:** load config → acquire lock → per source: discover → diff against inventory → sample/scan changed assets → update auto layer → extract relations → rebuild auto links → compute lineage → write report → release lock.
2. **Merge rule:** effective = manual if present, else auto. Auto writes target only the auto layer.
3. **Deletion rule:** auto records not seen become `missing` → `deleted` after grace period; manual records are never removed automatically.
4. **Rejection rule:** a manually rejected link or detection is remembered by key and never re-created automatically.
