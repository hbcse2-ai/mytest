from flask import Blueprint, flash, g, redirect, url_for

from .security import login_required, money
from .services import return_loan

bp = Blueprint("loans", __name__, url_prefix="/loans")


@bp.route("/<int:loan_id>/return", methods=["POST"])
@login_required
def return_book(loan_id):
    fine = return_loan(loan_id, g.user)  # raises 404 for loans that are not the caller's (unless admin)
    if fine:
        flash(f"Book returned late. A fine of {money(fine)} was charged.", "error")
    else:
        flash("Book returned. Thank you!", "success")
    return redirect(url_for("admin.loans" if g.user["role"] == "admin" else "main.dashboard"))
