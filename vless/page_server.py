"""One private connection page or download per socket activation."""
from pathlib import Path
import sys

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import feed
    sys.exit(feed.serve({}, True, standalone=True))
