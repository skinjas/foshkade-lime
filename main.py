"""Optional local/Railpack entry point; the production WSGI app is foshkade:app."""
import os
from foshkade import app

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "5000")), debug=False)
