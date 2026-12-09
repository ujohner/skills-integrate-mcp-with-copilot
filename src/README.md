# Mergington High School Activities API

A super simple FastAPI application that allows students to view and sign up for extracurricular activities.

## Features

- View all available extracurricular activities
- Teacher-only sign-up and unregister actions
- Public view of activities and registered participants

## Teacher Authentication

Configure the teacher login through environment variables. Do not commit credentials
or session secrets to the repository:

```sh
export TEACHER_USERNAME="teacher"
export TEACHER_PASSWORD="<a strong password>"
export SESSION_SECRET="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
```

`SESSION_SECRET` must be at least 32 characters. For local development over plain
HTTP, set `COOKIE_SECURE=false`; HTTPS deployments should keep the secure-cookie
default. Teachers can log in from the top-right button. The signed, HTTP-only session
cookie expires after eight hours.

If teacher credentials are not configured, activity-changing API requests are
rejected.

## Getting Started

1. Install the dependencies:

   ```
   pip install fastapi uvicorn
   ```

2. Run the application:

   ```
   python app.py
   ```

3. Open your browser and go to:
   - API documentation: http://localhost:8000/docs
   - Alternative documentation: http://localhost:8000/redoc

## API Endpoints

| Method | Endpoint                                                          | Description                                                         |
| ------ | ----------------------------------------------------------------- | ------------------------------------------------------------------- |
| GET    | `/activities`                                                     | Get all activities with their details and current participant count |
| GET    | `/auth/status`                                                    | Check whether the current browser is logged in as a teacher         |
| POST   | `/auth/login`                                                      | Log in with configured teacher credentials                         |
| POST   | `/auth/logout`                                                     | Log out the current browser                                         |
| POST   | `/activities/{activity_name}/signup?email=student@mergington.edu` | Teacher-only sign up for an activity                                |
| DELETE | `/activities/{activity_name}/unregister?email=student@mergington.edu` | Teacher-only unregister a student                                |

## Data Model

The application uses a simple data model with meaningful identifiers:

1. **Activities** - Uses activity name as identifier:

   - Description
   - Schedule
   - Maximum number of participants allowed
   - List of student emails who are signed up

2. **Students** - Uses email as identifier:
   - Name
   - Grade level

All data is stored in memory, which means data will be reset when the server restarts.
