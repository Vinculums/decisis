---
type: Decision
decisis_file: ui-does-not-import-db
domain: shop/ui
id: decision:ui-does-not-import-db
statement: Code under the user interface does not import the database layer.
title: The user interface reads data through the API, never the database layer
ABOUT:
  - evidence: the boundary is drawn on the user interface
    target: "[[Concept/shop-ui]]"
---

# The user interface reads data through the API, never the database layer

Code under the user interface does not import the database layer.
