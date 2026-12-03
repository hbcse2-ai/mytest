"""Catalogue: everyone can search; teachers/students borrow; admins add, edit and delete."""
import re

from flask import Blueprint, abort, flash, g, redirect, render_template, request, url_for

from .db import get_db
from .security import clean_text, login_required, roles_required
from .services import LibraryError, delete_book, issue_book, save_book

bp = Blueprint("books", __name__, url_prefix="/books")
PAGE_SIZE = 20


def _like_pattern(term):
    escaped = term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


@bp.route("/")
@login_required
def catalog():
    q = clean_text(request.args.get("q"), 100)
    page = request.args.get("page", "1")
    page = int(page) if page.isdigit() and 0 < int(page) < 10_000 else 1
    sql = (
        "SELECT b.*, b.total_copies - (SELECT COUNT(*) FROM loans l WHERE l.book_id = b.id AND l.returned_at IS NULL)"
        " AS available FROM books b WHERE b.is_deleted = 0"
    )
    params = []
    if q:
        sql += (
            " AND (b.title LIKE ? ESCAPE '\\' OR b.author LIKE ? ESCAPE '\\'"
            " OR b.isbn LIKE ? ESCAPE '\\' OR b.category LIKE ? ESCAPE '\\')"
        )
        params += [_like_pattern(q)] * 4
    sql += " ORDER BY b.title COLLATE NOCASE LIMIT ? OFFSET ?"
    params += [PAGE_SIZE + 1, (page - 1) * PAGE_SIZE]
    rows = get_db().execute(sql, params).fetchall()
    mine = {
        r["book_id"]
        for r in get_db().execute("SELECT book_id FROM loans WHERE user_id = ? AND returned_at IS NULL", (g.user["id"],))
    }
    return render_template(
        "books/catalog.html", books=rows[:PAGE_SIZE], q=q, page=page, has_next=len(rows) > PAGE_SIZE, mine=mine
    )


@bp.route("/<int:book_id>/borrow", methods=["POST"])
@roles_required("teacher", "student")
def borrow(book_id):
    try:
        _, due = issue_book(book_id, g.user["id"], g.user["id"])
        flash(f"Book issued. Please return it by {due.strftime('%d %b %Y')}.", "success")
    except LibraryError as exc:
        flash(str(exc), "error")
    return redirect(request.referrer if _same_site(request.referrer) else url_for("books.catalog"))


def _same_site(url):
    return bool(url) and url.startswith(request.host_url)


def _validate_book_form(form):
    data = {
        "title": clean_text(form.get("title"), 200),
        "author": clean_text(form.get("author"), 200),
        "category": clean_text(form.get("category"), 100),
        "isbn": re.sub(r"[\s-]", "", form.get("isbn", ""))[:20].upper(),
    }
    errors = []
    if not data["title"]:
        errors.append("Title is required.")
    if not data["author"]:
        errors.append("Author is required.")
    if data["isbn"] and not re.fullmatch(r"\d{9}[\dX]|\d{13}", data["isbn"]):
        errors.append("ISBN must be 10 or 13 digits (ISBN-10 may end in X).")
    copies = form.get("copies", "").strip()
    if copies.isdigit() and 1 <= int(copies) <= 1000:
        data["copies"] = int(copies)
    else:
        errors.append("Copies must be a whole number from 1 to 1000.")
    return data, errors


@bp.route("/add", methods=["GET", "POST"])
@roles_required("admin")
def add():
    if request.method == "POST":
        data, errors = _validate_book_form(request.form)
        if not errors:
            try:
                save_book(data, g.user["id"])
                flash(f"Added “{data['title']}”.", "success")
                return redirect(url_for("books.catalog"))
            except LibraryError as exc:
                errors.append(str(exc))
        for e in errors:
            flash(e, "error")
        return render_template("books/form.html", book=request.form, mode="add"), 400
    return render_template("books/form.html", book={"copies": 1}, mode="add")


@bp.route("/<int:book_id>/edit", methods=["GET", "POST"])
@roles_required("admin")
def edit(book_id):
    book = get_db().execute("SELECT * FROM books WHERE id = ? AND is_deleted = 0", (book_id,)).fetchone()
    if book is None:
        abort(404)
    if request.method == "POST":
        data, errors = _validate_book_form(request.form)
        if not errors:
            try:
                save_book(data, g.user["id"], book_id)
                flash("Book updated.", "success")
                return redirect(url_for("books.catalog"))
            except LibraryError as exc:
                errors.append(str(exc))
        for e in errors:
            flash(e, "error")
        return render_template("books/form.html", book=request.form, mode="edit", book_id=book_id), 400
    form = dict(book)
    form["copies"] = book["total_copies"]
    return render_template("books/form.html", book=form, mode="edit", book_id=book_id)


@bp.route("/<int:book_id>/delete", methods=["POST"])
@roles_required("admin")
def delete(book_id):
    try:
        delete_book(book_id, g.user["id"])
        flash("Book deleted.", "success")
    except LibraryError as exc:
        flash(str(exc), "error")
    return redirect(url_for("books.catalog"))
