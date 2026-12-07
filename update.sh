#!/bin/bash
# ScamCast: fetch new official alerts and show what needs reviewing.
# Usage:  ./update.sh          (fetch + review list)
#         ./update.sh site     (rebuild the public page after reviewing)
cd "$(dirname "$0")"
if [ "$1" = "site" ]; then
  python3 scamcast/backtest.py > /dev/null && python3 scamcast/calib_eval.py > /dev/null && python3 scamcast/build_site.py
  exit
fi
python3 scamcast/ingest.py
python3 scamcast/review.py refilter
python3 scamcast/autoreview.py
echo
echo "== To review =="
python3 scamcast/review.py list
