from flask import render_template, current_app
from flask_babel import _
from app.email import send_email


def email_password_reset(user):
    token = user.get_reset_password_token()
    send_email(subject=_('[niitii] Reset Your Password'),
               sender=current_app.config['MAIL_SENDER'],
               recipient=[user.email],
               text_body=render_template('email/reset_password.txt', user=user, token=token),
               html_body=render_template('email/reset_password.html', user=user, token=token))


def email_password_notice(user, actor):
    send_email(subject=_('[niitii] New Password'),
               sender=current_app.config['MAIL_SENDER'],
               recipient=[user.email],
               text_body=render_template('email/password_notice.txt', user=user, actor=actor),
               html_body=render_template('email/password_notice.html', user=user, actor=actor))


def email_confirm_account(user):
    token = user.generate_confirmation_token()
    send_email(subject=_('[niitii] Confirm Account'),
               sender=current_app.config['MAIL_SENDER'],
               recipient=[user.email],
               text_body=render_template('email/confirm_account.txt', user=user, token=token),
               html_body=render_template('email/confirm_account.html', user=user, token=token))


def email_change(user, email):
    token = user.generate_change_email_token(email)
    send_email(subject=_('[niitii] Confirm Email'),
               sender=current_app.config['MAIL_SENDER'],
               recipient=[email],
               text_body=render_template('email/change_email.txt', user=user, token=token),
               html_body=render_template('email/change_email.html', user=user, token=token))


def email_admin_token(user):
    token = user.admin_token
    send_email(subject=_('[niitii] Admin Token'),
               sender=current_app.config['MAIL_SENDER'],
               recipient=[user.email],
               text_body=render_template('email/admin_token.txt', user=user, token=token),
               html_body=render_template('email/admin_token.html', user=user, token=token))
