# ─────────────────────────────────────────────────────────────────────────────
#  IMPORTS
#  We bring in the tools we need:
#  - Flask        : the web framework that runs our app
#  - render_template : loads an HTML file and sends it to the browser
#  - request      : lets us read data the user sent (forms, JSON, URL params)
#  - redirect     : sends the user to a different page
#  - url_for      : builds a URL from a function name (safer than hardcoding)
#  - session      : stores data about the logged-in user (like a cookie)
#  - flash        : sends a one-time message to show on the next page
#  - jsonify      : converts Python dicts/lists into JSON for API responses
#  - generate_password_hash / check_password_hash : securely store passwords
#  - wraps        : needed to build our own login_required decorator
#  - mysql.connector : connects Python to our MySQL database
# ─────────────────────────────────────────────────────────────────────────────
from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify
from werkzeug.security import generate_password_hash, check_password_hash
from functools import wraps
import mysql.connector


# Create the Flask app and set a secret key.
# The secret key is used to sign the session cookie so it can't be tampered with.
app = Flask(__name__)
app.secret_key = "notesapp_secret_2024"  # In production, use a strong random key and keep it secret!


# ─────────────────────────────────────────────────────────────────────────────
#  DATABASE HELPERS
#  These two functions handle ALL database communication in the app.
#  Every route uses them instead of writing raw connection code each time.
# ─────────────────────────────────────────────────────────────────────────────

def get_db():
    """
    Opens a fresh connection to the MySQL database and returns it.
    Called every time we need to run a query.
    """
    return mysql.connector.connect(
        host="localhost",
        user="root",
        password="root",
        database="notes",
        autocommit=True   # automatically saves changes without needing db.commit() every time
    )


def query(sql, args=(), one=False, commit=False):
    """
    A single function to run ANY SQL statement.

    How to use it:
      query("SELECT ...")              → returns a list of rows (all results)
      query("SELECT ...", one=True)   → returns just one row (or None)
      query("INSERT ...", commit=True) → saves the change, returns the new row's id
      query("UPDATE ...", commit=True) → saves the change
      query("DELETE ...", commit=True) → saves the change

    'args' are the values that replace the %s placeholders in the SQL.
    Using %s placeholders (instead of string formatting) protects against SQL injection.
    """
    db  = get_db()
    cur = db.cursor(dictionary=True)  # dictionary=True means rows come back as dicts, not tuples
    cur.execute(sql, args)

    if commit:
        # For INSERT / UPDATE / DELETE — save the change and return the new row id
        db.commit()
        last_id = cur.lastrowid
        db.close()
        return last_id

    # For SELECT — fetch and return the result
    result = cur.fetchone() if one else cur.fetchall()
    db.close()
    return result


# ─────────────────────────────────────────────────────────────────────────────
#  SMALL HELPER FUNCTIONS
#  Reusable pieces of logic used across multiple routes.
# ─────────────────────────────────────────────────────────────────────────────

def current_user_id():
    """
    Returns the id of the currently logged-in user from the session.
    If no one is logged in, returns None.
    We use this everywhere we need to filter data by user.
    """
    return session.get('user_id')


def format_note_dates(note):
    """
    The database stores dates as Python datetime objects.
    This function converts them into a readable string like 'Jan 05, 2025 03:30 PM'
    so they display nicely in the frontend.
    Called on every note before sending it to the browser.
    """
    note['created_at'] = note['created_at'].strftime('%b %d, %Y %I:%M %p') if note['created_at'] else ''
    note['updated_at'] = note['updated_at'].strftime('%b %d, %Y %I:%M %p') if note['updated_at'] else ''
    return note


def save_history(note_id, action, title):
    """
    Records what the user just did to a note (created, edited, deleted, archived, restored).
    This is called after every important action so the History tab stays up to date.
    """
    query(
        "INSERT INTO history (user_id, note_id, action, note_title) VALUES (%s, %s, %s, %s)",
        (current_user_id(), note_id, action, title),
        commit=True
    )


def login_required(f):
    """
    A decorator we put on API routes to protect them.
    If the user is NOT logged in and tries to call an API route,
    they get a 401 Unauthorized error instead of the actual data.

    Usage: just add @login_required above any route function.
    """
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_id' not in session:
            # User is not logged in — block the request
            return jsonify({'error': 'Unauthorized'}), 401
        # User is logged in — allow the request to continue
        return f(*args, **kwargs)
    return decorated


# ─────────────────────────────────────────────────────────────────────────────
#  AUTH ROUTES
#  These handle everything related to accounts: register, login, logout.
# ─────────────────────────────────────────────────────────────────────────────

@app.route('/')
def home():
    """
    The root URL '/'.
    We don't show anything here — just immediately send the user to the login page.
    """
    return redirect(url_for('login'))


@app.route('/register', methods=['GET', 'POST'])
def register():
    """
    GET  /register → show the registration form (register.html)
    POST /register → process the form the user submitted

    Steps when the form is submitted:
      1. Read the values the user typed in
      2. Check that the two passwords match
      3. Check that the email/username isn't already taken in the database
      4. If all good, hash the password and save the new user
      5. Show a success message and send them to the login page
    """
    if request.method == 'POST':

        # Step 1 — Read form values (.strip() removes accidental spaces)
        fullname = request.form['fullname'].strip()
        email    = request.form['email'].strip()
        username = request.form['username'].strip()
        password = request.form['password']
        confirm  = request.form['confirm_password']

        # Step 2 — Make sure both passwords are the same
        if password != confirm:
            flash("Passwords do not match.", "danger")
            return redirect(url_for('register'))

        # Step 3 — Check if this email or username already exists in the database
        existing = query(
            "SELECT id FROM users WHERE email=%s OR username=%s",
            (email, username),
            one=True
        )
        if existing:
            flash("Email or username already taken.", "danger")
            return redirect(url_for('register'))

        # Step 4 — Save the new user (password is hashed, never stored as plain text)
        query(
            "INSERT INTO users (fullname, email, username, password) VALUES (%s, %s, %s, %s)",
            (fullname, email, username, generate_password_hash(password)),
            commit=True
        )

        # Step 5 — Tell the user it worked and send them to login
        flash("Account created! Please login.", "success")
        return redirect(url_for('login'))

    # If it's a GET request, just show the registration form
    return render_template('register.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    """
    GET  /login → show the login form (login.html)
    POST /login → check the username and password the user submitted

    Steps when the form is submitted:
      1. Read the username and password from the form
      2. Look up the user in the database by username
      3. If found, check if the password matches the stored hash
      4. If correct, save the user's info in the session and go to the notes page
      5. If wrong, show an error and stay on the login page
    """
    if request.method == 'POST':

        # Step 1 — Read form values
        username = request.form['username'].strip()
        password = request.form['password']

        # Step 2 — Find the user in the database
        user = query("SELECT * FROM users WHERE username=%s", (username,), one=True)

        # Step 3 & 4 — Check password and log in if correct
        if user and check_password_hash(user['password'], password):
            # Save user info in the session so we know who is logged in
            session['user_id']  = user['id']
            session['username'] = user['username']
            session['fullname'] = user['fullname']
            return redirect(url_for('notes_page'))

        # Step 5 — Wrong credentials
        flash("Invalid username or password.", "danger")
        return redirect(url_for('login'))

    # If it's a GET request, just show the login form
    return render_template('login.html')


@app.route('/logout')
def logout():
    """
    GET /logout
    Clears everything from the session (logs the user out),
    shows a goodbye message, and sends them back to the login page.
    """
    session.clear()
    flash("Logged out successfully.", "success")
    return redirect(url_for('login'))


# ─────────────────────────────────────────────────────────────────────────────
#  NOTES PAGE
# ─────────────────────────────────────────────────────────────────────────────

@app.route('/notes')
def notes_page():
    """
    GET /notes
    This is the main page of the app where the user manages their notes.
    If the user is not logged in, send them to login first.
    If they are logged in, load the index.html page.
    The actual note data is loaded separately by the JavaScript on that page
    using the API routes below.
    """
    if 'user_id' not in session:
        return redirect(url_for('login'))
    return render_template('index.html')


# ─────────────────────────────────────────────────────────────────────────────
#  API — NOTES
#  These are JSON API routes called by the JavaScript in index.html.
#  They don't return HTML pages — they return JSON data.
#  All of them require the user to be logged in (@login_required).
# ─────────────────────────────────────────────────────────────────────────────

@app.route('/api/notes', methods=['GET'])
@login_required
def api_get_notes():
    """
    GET /api/notes
    Returns a list of notes for the logged-in user as JSON.

    Optional URL parameters:
      ?view=all       → show all non-archived notes (default)
      ?view=favorites → show only favorited notes
      ?view=archived  → show only archived notes
      ?q=keyword      → filter notes whose title or content contains the keyword

    Steps:
      1. Read the 'view' and 'q' parameters from the URL
      2. Build the SQL query based on the view filter
      3. Add a search filter if the user typed something in the search box
      4. Run the query, format the dates, and return the notes as JSON
    """
    # Step 1 — Read URL parameters
    view   = request.args.get('view', 'all')   # default is 'all'
    search = request.args.get('q', '').strip()

    # Step 2 — Start building the SQL query for this user
    sql  = "SELECT * FROM notes WHERE user_id=%s"
    args = [current_user_id()]

    if view == 'favorites':
        sql += " AND is_favorite=1 AND is_archived=0"   # only favorited, not archived
    elif view == 'archived':
        sql += " AND is_archived=1"                     # only archived
    else:
        sql += " AND is_archived=0"                     # all normal (non-archived) notes

    # Step 3 — If the user searched for something, filter by title or content
    if search:
        sql  += " AND (title LIKE %s OR content LIKE %s)"
        args += [f"%{search}%", f"%{search}%"]   # %keyword% means "contains keyword"

    # Pinned notes come first, then sorted by most recently updated
    sql += " ORDER BY is_pinned DESC, updated_at DESC"

    # Step 4 — Run the query, format dates, and return as JSON
    notes = query(sql, args)
    notes = [format_note_dates(note) for note in notes]
    return jsonify(notes)


@app.route('/api/notes', methods=['POST'])
@login_required
def api_create_note():
    """
    POST /api/notes
    Creates a brand new note for the logged-in user.
    The note data (title, content, category) is sent as JSON in the request body.

    Steps:
      1. Read the title, content, and category from the JSON body
      2. Check if a note with the same title already exists for this user
      3. If duplicate, return a 409 error with a message
      4. If all good, insert the note into the database
      5. Save a 'created' entry in history
      6. Return the newly created note as JSON with status 201 (Created)
    """
    # Step 1 — Read the JSON data sent by the browser
    data     = request.get_json()
    title    = data.get('title', 'Untitled').strip() or 'Untitled'  # default to 'Untitled' if empty
    content  = data.get('content', '')
    category = data.get('category', '')

    # Step 2 — Check if this user already has a note with the same title
    duplicate = query(
        "SELECT id FROM notes WHERE user_id=%s AND title=%s",
        (current_user_id(), title),
        one=True
    )

    # Step 3 — Block the creation if a duplicate title is found
    if duplicate:
        return jsonify({'error': '⚠️ Title already exists! Please use another title.'}), 409

    # Step 4 — Insert the new note and get its auto-generated id
    note_id = query(
        "INSERT INTO notes (user_id, title, content, category) VALUES (%s, %s, %s, %s)",
        (current_user_id(), title, content, category),
        commit=True
    )

    # Step 5 — Record this action in history
    save_history(note_id, 'created', title)

    # Step 6 — Fetch the full note from DB and return it
    note = query("SELECT * FROM notes WHERE id=%s", (note_id,), one=True)
    return jsonify(format_note_dates(note)), 201


@app.route('/api/notes/<int:note_id>', methods=['PUT'])
@login_required
def api_update_note(note_id):
    """
    PUT /api/notes/<note_id>
    Updates an existing note's title, content, or category.
    'note_id' comes from the URL (e.g. /api/notes/5 updates note with id=5).

    Steps:
      1. Find the note in the database (make sure it belongs to this user)
      2. If not found, return a 404 error
      3. Read the new values from the JSON body (keep old values if not provided)
      4. Update the note in the database
      5. Save an 'edited' entry in history
      6. Return the updated note as JSON
    """
    data = request.get_json()

    # Step 1 — Find the note and confirm it belongs to the logged-in user
    note = query(
        "SELECT * FROM notes WHERE id=%s AND user_id=%s",
        (note_id, current_user_id()),
        one=True
    )

    # Step 2 — Note doesn't exist or doesn't belong to this user
    if not note:
        return jsonify({'error': 'Note not found.'}), 404

    # Step 3 — Use new values if provided, otherwise keep the existing ones
    title    = data.get('title',    note['title']).strip() or 'Untitled'
    content  = data.get('content',  note['content'])
    category = data.get('category', note['category'])

    # Step 4 — Save the updated values to the database
    query(
        "UPDATE notes SET title=%s, content=%s, category=%s WHERE id=%s AND user_id=%s",
        (title, content, category, note_id, current_user_id()),
        commit=True
    )

    # Step 5 — Record this action in history
    save_history(note_id, 'edited', title)

    # Step 6 — Fetch the updated note and return it
    updated_note = query("SELECT * FROM notes WHERE id=%s", (note_id,), one=True)
    return jsonify(format_note_dates(updated_note))


@app.route('/api/notes/<int:note_id>', methods=['DELETE'])
@login_required
def api_delete_note(note_id):
    """
    DELETE /api/notes/<note_id>
    Permanently deletes a single note.

    Steps:
      1. Find the note (confirm it belongs to this user)
      2. If not found, return a 404 error
      3. Save a 'deleted' entry in history (before deleting, so we still have the title)
      4. Delete the note from the database
      5. Return success
    """
    # Step 1 — Find the note
    note = query(
        "SELECT title FROM notes WHERE id=%s AND user_id=%s",
        (note_id, current_user_id()),
        one=True
    )

    # Step 2 — Not found
    if not note:
        return jsonify({'error': 'Note not found.'}), 404

    # Step 3 — Save history first (we need the title before it's gone)
    save_history(note_id, 'deleted', note['title'])

    # Step 4 — Delete the note
    query(
        "DELETE FROM notes WHERE id=%s AND user_id=%s",
        (note_id, current_user_id()),
        commit=True
    )

    # Step 5 — Confirm success
    return jsonify({'success': True})


@app.route('/api/notes/bulk-delete', methods=['POST'])
@login_required
def api_bulk_delete():
    """
    POST /api/notes/bulk-delete
    Deletes multiple notes at once.
    The list of note ids is sent as JSON: { "ids": [1, 2, 3] }

    Steps:
      1. Read the list of ids from the JSON body
      2. Loop through each id
      3. For each one, find the note, save history, then delete it
      4. Return success when all are done
    """
    # Step 1 — Read the list of ids
    ids = request.get_json().get('ids', [])

    # Step 2 & 3 — Delete each note one by one
    for note_id in ids:
        note = query(
            "SELECT title FROM notes WHERE id=%s AND user_id=%s",
            (note_id, current_user_id()),
            one=True
        )
        if note:
            save_history(note_id, 'deleted', note['title'])
            query(
                "DELETE FROM notes WHERE id=%s AND user_id=%s",
                (note_id, current_user_id()),
                commit=True
            )

    # Step 4 — All done
    return jsonify({'success': True})


@app.route('/api/notes/<int:note_id>/pin', methods=['POST'])
@login_required
def api_pin_note(note_id):
    """
    POST /api/notes/<note_id>/pin
    Toggles the pin status of a note on or off.
    Pinned notes always appear at the top of the list.

    Steps:
      1. Find the note and read its current is_pinned value (0 or 1)
      2. Flip the value: if it was 1 (pinned), make it 0 (unpinned), and vice versa
      3. Save the new value to the database
      4. Return the new pin status
    """
    # Step 1 — Get current pin status
    note = query(
        "SELECT is_pinned FROM notes WHERE id=%s AND user_id=%s",
        (note_id, current_user_id()),
        one=True
    )
    if not note:
        return jsonify({'error': 'Note not found.'}), 404

    # Step 2 — Flip the value (0 → 1, or 1 → 0)
    new_value = 0 if note['is_pinned'] else 1

    # Step 3 — Save the new value
    query(
        "UPDATE notes SET is_pinned=%s WHERE id=%s AND user_id=%s",
        (new_value, note_id, current_user_id()),
        commit=True
    )

    # Step 4 — Return the new status so the frontend can update the UI
    return jsonify({'is_pinned': new_value})


@app.route('/api/notes/<int:note_id>/favorite', methods=['POST'])
@login_required
def api_favorite_note(note_id):
    """
    POST /api/notes/<note_id>/favorite
    Toggles the favorite status of a note on or off.
    Favorited notes appear in the Favorites view.

    Steps:
      1. Find the note and read its current is_favorite value (0 or 1)
      2. Flip the value
      3. Save the new value to the database
      4. Return the new favorite status
    """
    # Step 1 — Get current favorite status
    note = query(
        "SELECT is_favorite FROM notes WHERE id=%s AND user_id=%s",
        (note_id, current_user_id()),
        one=True
    )
    if not note:
        return jsonify({'error': 'Note not found.'}), 404

    # Step 2 — Flip the value
    new_value = 0 if note['is_favorite'] else 1

    # Step 3 — Save the new value
    query(
        "UPDATE notes SET is_favorite=%s WHERE id=%s AND user_id=%s",
        (new_value, note_id, current_user_id()),
        commit=True
    )

    # Step 4 — Return the new status
    return jsonify({'is_favorite': new_value})


@app.route('/api/notes/<int:note_id>/archive', methods=['POST'])
@login_required
def api_archive_note(note_id):
    """
    POST /api/notes/<note_id>/archive
    Toggles archive/restore for a note.
    Archived notes are hidden from the main view but not deleted.
    Calling this again on an archived note restores it.

    Steps:
      1. Find the note and read its current is_archived value (0 or 1)
      2. Flip the value
      3. Save the new value to the database
      4. Decide the action name: 'archived' or 'restored'
      5. Save to history and return the new status
    """
    # Step 1 — Get current archive status
    note = query(
        "SELECT is_archived, title FROM notes WHERE id=%s AND user_id=%s",
        (note_id, current_user_id()),
        one=True
    )
    if not note:
        return jsonify({'error': 'Note not found.'}), 404

    # Step 2 — Flip the value
    new_value = 0 if note['is_archived'] else 1

    # Step 3 — Save the new value
    query(
        "UPDATE notes SET is_archived=%s WHERE id=%s AND user_id=%s",
        (new_value, note_id, current_user_id()),
        commit=True
    )

    # Step 4 — Figure out what action to record
    action = 'restored' if new_value == 0 else 'archived'

    # Step 5 — Save to history and return
    save_history(note_id, action, note['title'])
    return jsonify({'is_archived': new_value})


# ─────────────────────────────────────────────────────────────────────────────
#  API — HISTORY
#  These routes handle the activity history (what the user did and when).
# ─────────────────────────────────────────────────────────────────────────────

@app.route('/api/history', methods=['GET'])
@login_required
def api_get_history():
    """
    GET /api/history
    Returns the last 50 actions the logged-in user performed on their notes.
    Each row shows: what action was done, on which note, and when.
    Dates are formatted into readable strings before sending.
    """
    rows = query(
        "SELECT * FROM history WHERE user_id=%s ORDER BY acted_at DESC LIMIT 50",
        (current_user_id(),)
    )
    for row in rows:
        row['acted_at'] = row['acted_at'].strftime('%b %d, %Y %I:%M %p')
    return jsonify(rows)


@app.route('/api/history', methods=['DELETE'])
@login_required
def api_clear_history():
    """
    DELETE /api/history
    Deletes ALL history records for the logged-in user.
    This is called when the user clicks the 'Clear History' button.
    """
    query("DELETE FROM history WHERE user_id=%s", (current_user_id(),), commit=True)
    return jsonify({'success': True})


# ─────────────────────────────────────────────────────────────────────────────
#  RUN THE APP
#  This block only runs when you execute this file directly (python app.py).
#  debug=True means the server auto-restarts when you save changes,
#  and shows detailed error pages if something goes wrong.
# ─────────────────────────────────────────────────────────────────────────────

if __name__ == '__main__':
    app.run(debug=True)