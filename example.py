"""Write a new synthetic demo in the current directory."""
from zipfile import ZipFile, ZIP_DEFLATED

if __name__ == "__main__":
    with ZipFile("demo.zip", "x", ZIP_DEFLATED) as archive:
        archive.writestr("site/index.html", "<title>Example</title>")
        archive.writestr("site/说明.txt", "Synthetic release")
