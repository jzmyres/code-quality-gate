{
  "schema": 3,
  "scope": "full",
  "decision": "rejected",
  "state": "accepted_with_exceptions",
  "revision": "19eec1b901082e4ccc93c5e0f9721a2211747ad3",
  "policy_sha256": "06ae2a04b2163556884e6c85ee15a0a9b1a9b5df921f573a89d2f12fe0af3f36",
  "obligations": [],
  "checks": [
    {
      "id": "inventory",
      "adapter": "inventory",
      "execution": "completed",
      "outcome": "pass",
      "satisfied": true,
      "reason": null,
      "findings": [],
      "measurement": {
        "inventory": [{"path": "quality-gate-speculative-generality.toml", "class": "make-toml", "lines": 644, "kind": "text"}]
      }
    },
    {
      "id": "hygiene",
      "adapter": "hygiene",
      "execution": "completed",
      "outcome": "pass",
      "satisfied": true,
      "reason": null,
      "findings": []
    },
    {
      "id": "comments",
      "adapter": "comments",
      "execution": "completed",
      "outcome": "fail",
      "satisfied": true,
      "reason": "ratchet findings did not satisfy the threshold or baseline",
      "findings": [
        {
          "subject": "quality-gate-speculative-generality.toml:comment/1c31195e7e4f96b27b57977750df30cbbfa434fd7839fc47873a23b2a6dbaa67",
          "value": 2,
          "bound": 2,
          "threshold": 0,
          "baseline_reason": "pre-existing at c702f58e000591f3bcbdf0af846f11cfa6151798; burned down in GDT",
          "covered_by_baseline": true,
          "blocking": false,
          "location": "quality-gate-speculative-generality.toml:64",
          "expired": false,
          "measurement": {
            "path": "quality-gate-speculative-generality.toml",
            "line": 64,
            "text": "# measure (budget), unused_default"
          },
          "locations": [
            {
              "path": "quality-gate-speculative-generality.toml",
              "start_line": 64,
              "end_line": 64
            },
            {
              "path": "quality-gate-speculative-generality.toml",
              "start_line": 166,
              "end_line": 166
            }
          ]
        }
      ],
      "measurement": {
        "findings": [
          {
            "path": "quality-gate-speculative-generality.toml",
            "line": 64,
            "text": "# measure (budget), unused_default"
          },
          {
            "path": "quality-gate-speculative-generality.toml",
            "line": 166,
            "text": "# measure (budget), unused_default"
          }
        ]
      }
    }
  ]
}
