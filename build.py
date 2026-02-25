"""Utility to create a static build of the Flask templates.

Because Netlify can only host static assets, the script simply copies the
rendered templates to a `dist/` directory.  None of the Python logic (login,
security, database, etc.) is functional in the build; the goal is just to
produce a directory that you can drag‑and‑drop on the Netlify UI or point the
`publish` folder at in a `netlify.toml` file.

Usage:
    python build.py

After running the command you'll have a `dist/` folder with `index.html` and
`admin.html`.  Drop `dist/` on Netlify or zip it up and upload as a site.
"""

import os
import shutil


def main():
    src_dir = os.path.join(os.getcwd(), "templates")
    dst_dir = os.path.join(os.getcwd(), "dist")

    if os.path.exists(dst_dir):
        shutil.rmtree(dst_dir)

    os.makedirs(dst_dir)

    # login.html becomes index.html so Netlify serves it at the root
    shutil.copy(
        os.path.join(src_dir, "login.html"),
        os.path.join(dst_dir, "index.html"),
    )

    # also copy the admin page in case you want to manually navigate to it
    shutil.copy(
        os.path.join(src_dir, "admin.html"),
        os.path.join(dst_dir, "admin.html"),
    )

    print("Static build created in 'dist/'. Upload that directory to Netlify.")


if __name__ == "__main__":
    main()
