from app import db, socketio
from app.decorators import permission_required
from app.main import bp
from app.models import User, Post, Comment, Conversation, Message, Notification, Tag, Vote, Photo, Flag, Chatii
from app.enums import PermissionEnum, FlagEnum, MaxCharEnum
from config import Config
from datetime import datetime, timezone, timedelta, date
from flask import abort, render_template, flash, redirect, request, url_for, g, current_app, request, make_response, session, json, send_from_directory
from flask_login import current_user, login_required
from flask_babel import _, get_locale
from flask_wtf import CSRFProtect
from flask_socketio import emit, join_room, leave_room, send
from time import time
from werkzeug.utils import secure_filename
import sqlalchemy as sa
import os
import uuid


@bp.before_app_request
def before_app_request():
    g.locale = str(get_locale())


@bp.before_request
def before_request():
    if current_user.is_authenticated:
        current_user.last_seen = datetime.now(timezone.utc)
        db.session.commit()

    if request.method == 'POST':
        g.lang = str(request.accept_languages).split(',')[0] if request.accept_languages != '*' else 'en-US'


@bp.route('/')
@bp.route('/home')
@bp.route('/index')
def index():
    lang = str(request.accept_languages).split(',')[0] if request.accept_languages != '*' else 'en-US'
    query = Post.get_index(lang)
    pagination = db.paginate(query, page=request.args.get('page', 1, type=int), per_page=current_app.config['POSTS_PER_PAGE'], error_out=False)
    for post in pagination.items:
        if not post.can_view():
            pagination.items.remove(post)

    return render_template('index.html', title=_('Index'), posts=pagination.items, pagination=pagination)


@bp.route('/search')
def search():
    q = request.args.get('q')
    if q:
        utc_offset = request.form.get('utcOffset', 0)
        query = Post.query_search(q, utc_offset)
        pagination = db.paginate(query, page=request.args.get('page', 1, type=int), per_page=current_app.config['POSTS_PER_PAGE'], error_out=False)
    else:
        return redirect(request.referrer)

    return render_template('search.html', title=_('Search'), posts=pagination.items, pagination=pagination, q=q)


@bp.route('/feed')
@login_required
def feed():
    current_user.last_feed_read_time = datetime.now(timezone.utc)
    query = current_user.get_feed()
    pagination = db.paginate(query, page=request.args.get('page', 1, type=int), per_page=current_app.config['POSTS_PER_PAGE'], error_out=False)
    db.session.commit()

    return render_template('feed.html', title=_('Feed') + f" - {current_user.username}", posts=pagination.items, pagination=pagination)


@bp.route('/new-post', methods=['GET', 'POST'])
@login_required
@permission_required('WRITE')
def new_post():
    if request.method == 'POST':
        nsfw = bool(request.form.get('nsfw', False))
        disable_comments = bool(request.form.get('disableComments', False))
        viewer = int(request.form.get('viewer'))
        utc_offset = request.form.get('utcOffset')
        title = request.form.get('title')
        body = request.form.get('body')
        post = Post(title=title, body=body, author=current_user, disable_comments=disable_comments, nsfw=nsfw, language=g.lang, viewer=viewer, utc_offset=utc_offset)
        db.session.add(post)
        db.session.flush()

        form_photos = [i for i in request.form.getlist('addPhotos')[0:5] if i]
        form_files = [i for i in request.files.getlist('photo')[0:5] if i]
        form_tags = list(set(request.form.get('tags').split()[0:5]))
        photo_name = []
        photo_link = []
        p_count = 0

        if form_photos:
            for i, f in enumerate(form_photos):
                photo_name.append(f"photo{i + 1}")
                photo_link.append(f)
                p_count += 1
            post.photos = json.dumps({"name": photo_name, "link": photo_link, "nsfw": nsfw})
        if form_files and p_count < 5:
            bucket = 'post-pics'
            for f in form_files:
                if Photo.allowed_file(f.filename):
                    f.filename = secure_filename(f.filename)
# filename start with date so name can end with filename.ext
                    name = f"{datetime.now(timezone.utc).strftime('%H%M%S-%f-')}{f.filename}"
                    Photo.upload_object(bucket, name, f, 'public-read', post.id)
                    photo_name.append(f.filename)
                    photo_link.append(f"{Config.SPACES_URL}/{bucket}/{name}")
            post.photos = json.dumps({"name": photo_name, "link": photo_link, "nsfw": nsfw})
        if request.form.get('tags'):
            form_tags = list(set(request.form.get('tags').split()[0:5]))
            for t in form_tags:
                new_tag = Tag(name=t.replace('#', ''), posts=[post])
                db.session.add(new_tag)
        db.session.commit()
        return redirect(url_for('main.index'))

    return render_template('new_post.html', title=_('New Post'))


@bp.route('/post/<int:id>')
def post(id):
    post = Post.query_post(id)
    if not post.can_view():
        return redirect(url_for('main.user', username=post.author.username))

    page = request.args.get('page', 1, type=int)
    if page == -1:
        page = (post.comments_count() - 1) // current_app.config['COMMENTS_PER_PAGE'] + 1
    query = post.get_comment()
    pagination = db.paginate(query, page=page, per_page=current_app.config['COMMENTS_PER_PAGE'], error_out=False)

    return render_template('post.html', title= f"{post.title} - {post.author.username}", user=post.author, post=post, comments=pagination.items, pagination=pagination)


@bp.route('/comment/<int:id>', methods=['POST'])
@login_required
@permission_required('COMMENT')
def comment(id):
    post = Post.query_post(id)
    if post.locked:
        return redirect(request.referrer)

    if not post.disable_comments:
        if request.form.get('pinComment') and post.pin_comments < 2 and (current_user == post.author or current_user.can('MODERATE', post.utc_offset)):
            pinned = True
        else:
            pinned = False

        direct = bool(request.form.get('directComment', False))
        ghost = bool(request.form.get('ghostComment', False))
        pinned = pinned if not ghost and not direct else False
        utc_offset = request.form.get('utcOffset')
        comment = Comment(author=current_user._get_current_object(), body=request.form.get('body'), post_id=id, user_id=current_user.id, pinned=pinned, direct=direct, ghost=ghost, language=g.lang, utc_offset=utc_offset)
        db.session.add(comment)
        db.session.flush()

        if direct:
            post.direct_comments_count()
        if pinned:
            post.pin_comments_count()
        post.comments_count()
        notice = db.session.execute(post.author.notifications.select().where((Notification.item_id == id) & (Notification.name == 'new_comment'))).scalar()
        body = comment.body_html if comment.body_html else request.form.get('body')
        sender = current_user.username if not ghost else ''
        if notice:
            payload = {"title": f"{post.title}", "body": f"{body}", "sender":f"{sender}"}
            notice.put_payload(payload)
            notice.timestamp = datetime.now(timezone.utc)
            notice.utc_offset = utc_offset
        else:
            payload = {"title": f"{post.title}", "body": f"{body}", "sender":f"{sender}"}
            post.author.add_notification(name='new_comment', payload=payload, item_id=id, item_type='comment', utc_offset=utc_offset)
        db.session.flush()
        post.author.put_notification_count()

    db.session.commit()
    return redirect(request.referrer)


@bp.route('/reply-comment/<int:id>', methods=['POST'])
@login_required
@permission_required('COMMENT')
def reply_comment(id):
    post = Post.query_post(id)
    if post.locked:
        return redirect(request.referrer)
    if not post.disable_comments:
        comment = Comment.query_comment(request.form.get('commentId'), True)
        if comment.direct:
            return redirect(request.referrer)
        c_author = User.query_user(request.form.get('authorName'), True)
        if comment:
            ghost = bool(request.form.get('ghostComment', False))
            utc_offset = request.form.get('utcOffset')
            reply = Comment(author=current_user._get_current_object(), body=request.form.get('body'), post_id=id, user_id=current_user.id, parent_id=comment.id, ghost=ghost, language=g.lang, utc_offset=utc_offset)
            db.session.add(reply)
            db.session.flush()

            post.comments_count()
            body = reply.body_html if reply.body_html else request.form.get('body')
            sender = current_user.username if not ghost else ''
            payload = {"title": f"{post.title}", "body": f"{body}", "sender":f"{sender}"}
            c_author.add_notification(name='replyComment', payload=payload, item_id=id, item_type='comment', utc_offset=utc_offset)

            db.session.flush()
            c_author.put_notification_count()

    db.session.commit()
    return redirect(request.referrer)


@bp.route('/vote-post/<int:id>', methods=['POST'])
@login_required
@permission_required('WRITE')
def vote_post(id):
    post = Post.query_post(id)
    vote = db.session.execute(sa.select(Vote).where((Vote.user_id == current_user.id) & (Vote.post_id == id))).scalar()
    voted = False

    if post.locked:
        return {"count": None}
    if not vote:
        utc_offset = request.form.get('utcOffset')
        vote = Vote(user=current_user._get_current_object(), user_id=current_user.id, post_id=id, utc_offset=utc_offset)
        voted = True
        db.session.add(vote)
    else:
        vote.del_self()

    db.session.flush()
    count = post.vote_count()
    db.session.commit()
    return {
      "count": f"{count}",
      "voted": True if voted else False
    }


@bp.route('/vote-comment/<int:id>', methods=['POST'])
@login_required
@permission_required('WRITE')
def vote_comment(id):
    post = Post.query_post(id)
    vote = db.session.execute(sa.select(Vote).where((Vote.user_id == current_user.id) & \
    (Vote.post_id == id) & (Vote.comment_id == request.form.get('inputId')))).scalar()
    comment = Comment.query_comment(request.form.get('inputId'), True)
    voted = False

    if post.locked or comment.direct or comment.disabled:
        return {"count": None}
    if not vote:
        utc_offset = request.form.get('utcOffset')
        vote = Vote(user_id=current_user.id, post_id=id, comment_id=comment.id, utc_offset=utc_offset)
        voted = True
        db.session.add(vote)
    else:
        vote.del_self()

    db.session.flush()
    count = comment.vote_count()
    db.session.commit()
    return {
      "count": f"{count}",
      "voted": True if voted else False
    }


@bp.route('/flag-post/<int:id>', methods=['POST'])
@login_required
def flag_post(id):
    post = Post.query_post(id)
    flag = db.session.execute(sa.select(Flag).where((Flag.user_id == current_user.id) & (Flag.post_id == id))).scalar()

    if post.locked:
        return {"count": None}
    if not flag:
        utc_offset = request.form.get('utcOffset')
        reason = FlagEnum[request.form.get('flag')].value
        flag = Flag(reason=reason, user_id=current_user.id, post_id=id, utc_offset=utc_offset)
        db.session.add(flag)
    else:
        flag.del_self()

    db.session.flush()
    count = post.flag_count()
    db.session.commit()
    return {"count": f"{count}"}


@bp.route('/edit-post/<int:id>', methods=['GET', 'POST'])
@login_required
def edit_post(id):
    post = Post.query_post(id)
    if current_user != post.author and not current_user.can('MODERATE', post.utc_offset) and not current_user.can('ADMIN'):
        return redirect(request.referrer)

    if request.method == 'POST':
        post.body = request.form.get('body') if request.form.get('body') else post.body
        post.edit_timestamp = datetime.now(timezone.utc)
        post.disable_comments = bool(request.form.get('disableComments', False))
        post.language = g.lang
        utc_time = datetime.now(timezone.utc).strftime('%Y%m%d-%H:%M')
        utc_offset = request.form.get('utcOffset')
        post.editor = f"{current_user.username}_{utc_time}_utc_{utc_offset}"
        nsfw = bool(request.form.get('nsfw', False))
        post.nsfw = nsfw
        post.viewer = int(request.form.get('viewer', 1))
        form_tags = list(set(request.form.get('tags').split()[0:5])) if request.form.get('tags') else None
        new_tags = [i for i in form_tags if i not in post.get_tag()] if form_tags else None
# remove all empty ('') items from 'addPhotos' and 'photo'
        form_photos = [i for i in request.form.getlist('addPhotos')[0:5] if i]
        form_files = [i for i in request.files.getlist('photo')[0:5] if i]
        bucket = 'post-pics'
        p_photos = post.get_photo()
        post.del_tag(form_tags)

        if new_tags:
            for t in new_tags:
                new_tag = Tag(name=t, posts=[post])
                db.session.add(new_tag)

        photo_name = p_photos['name'] if p_photos and p_photos['name'] else []
        photo_link = p_photos['link'] if p_photos and p_photos['link'] else []
        p_max = 5 - len(photo_link) if len(photo_link) > 0 else 0
        if p_max < 5 and form_photos:
            i = len(photo_link)
            for p in form_photos:
                photo_name.append(f"photo{i + 1}")
                photo_link.append(p)
                i += 1
                p_max += 1
            post.photos = json.dumps({"name": photo_name, "link": photo_link, "nsfw": nsfw})

        if p_max < 5 and form_files:
            photo_files = form_files[0:p_max] if p_max > 0 else form_files[0:5]
            for f in photo_files:
                if Photo.allowed_file(f.filename):
                    f.filename = secure_filename(f.filename)
                    name = f"{datetime.now(timezone.utc).strftime('%H%M%S-%f-')}{f.filename}"
                    Photo.upload_object(bucket, name, f, 'public-read', post.id)
                    photo_name.append(f.filename)
                    photo_link.append(f"{Config.SPACES_URL}/{bucket}/{name}")
            post.photos = json.dumps({"name": photo_name, "link": photo_link, "nsfw": nsfw})

        if request.form.getlist('delPhotos'):
            for p in request.form.getlist('delPhotos'):
                i = p_photos['link'].index(p)
                if "niitii-spaces" in p:
                    Photo.del_object('post-pics', p.removeprefix(f"{Config.SPACES_URL}/post-pics/"))
                del p_photos['name'][i]
                del p_photos['link'][i]

            photo_name = p_photos['name']
            photo_link = p_photos['link']
            if len(photo_name) > 0:
                post.photos = json.dumps({"name": photo_name, "link": photo_link, "nsfw": nsfw})
            else:
                post.photos = None

        if current_user.can('MODERATE'):
            post.locked = bool(request.form.get('lockPost', False))
            post.label = request.form.get('label')

        db.session.commit()
        response = url_for('main.post', id=post.id, _external=True)
        return {
        "redirect": f"{response}",
        }

    post_tags = " ".join(post.get_tag())
    return render_template('edit_post.html', title=_('Edit Post') + f" - {post.author.username }", user=current_user, post=post, tags=post_tags)


@bp.route('/del-post/<int:id>', methods=['POST'])
@login_required
def del_post(id):
    post = Post.query_post(id)
    if post.locked:
        return redirect(request.referrer)
    if post.user_id == current_user.id or current_user.can('MODERATE', post.utc_offset):
        post.del_self()
    db.session.commit()
    return redirect(url_for('main.index'))


@bp.route('/post/direct-comment/<int:id>')
@login_required
def direct_comment(id):
    post = Post.query_post(id, True)
    if current_user != post.author and not current_user.can('ADMIN', post.utc_offset):
        return redirect(url_for('main.post', id=id))
    query = post.get_direct_comment()
    pagination = db.paginate(query, page=request.args.get('page', 1, type=int), per_page=current_app.config['COMMENTS_PER_PAGE'], error_out=False)

    return render_template('direct_comment.html', title=_('Direct Comment') + f" - {post.author.username }", post=post, user=post.author, comments=pagination.items, pagination=pagination)


@bp.route('/post/my-comment/<int:id>')
@login_required
def my_comment(id):
    post = Post.query_post(id, True)
    query = post.get_my_comment()
    pagination = db.paginate(query, page=request.args.get('page', 1, type=int), per_page=current_app.config['COMMENTS_PER_PAGE'], error_out=False)

    return render_template('my_comment.html', title=_('My Comment') + f" - {post.author.username }", post=post, user=post.author, comments=pagination.items, pagination=pagination)


@bp.route('/user-comment/<username>')
@login_required
def user_comment(username):
    user = User.query_user(username)
    if current_user.username != user.username and not current_user.can('MODERATE', user.utc_offset):
        return redirect(request.referrer)
    query = user.query_comment()
    pagination = db.paginate(query, page=request.args.get('page', 1, type=int), per_page=current_app.config['COMMENTS_PER_PAGE'], error_out=False)

    return render_template('user_comment.html', title=_('User Comment') + f" - {user.username }", comments=pagination.items, user=user, pagination=pagination)


@bp.route('/disable-comment/<int:id>', methods=['POST'])
@login_required
def disable_comment(id):
    comment = Comment.query_comment(id)
    post = Post.query_post(comment.post_id)
    if post.locked:
        return redirect(request.referrer)
    if current_user != post.author:
        return redirect(request.referrer)

    comment.disabled = True if request.form.get('submit') == 'disable' else False
    db.session.flush()
    db.session.commit()
    return redirect(request.referrer)


@bp.route('/del-comment/<int:id>', methods=['POST'])
@login_required
def del_comment(id):
    comment = Comment.query_comment(id)
    post = Post.query_post(comment.post_id)
    if post.locked:
        return redirect(request.referrer)
    if current_user != comment.author and current_user != post.author and not current_user.can('MODERATE', post.utc_offset):
        return redirect(request.referrer)
    if comment.direct:
        post.direct_comments -= 1
    if comment.pinned:
        post.pin_comments -= 1
    if current_user != comment.author and not comment.direct and not comment.ghost and not comment.pinned:
        post.removed_comments += 1

    post.comments -= 1
    comment.del_self()
    db.session.flush()
    db.session.commit()
    return redirect(request.referrer)


@bp.route('/tag/<name>')
def view_tag(name):
    tag = Tag.query_tag(name)
    query = Post.tag_query(name)
    pagination = db.paginate(query, page=request.args.get('page', 1, type=int), per_page=current_app.config['POSTS_PER_PAGE'], error_out=False)

    return render_template('tag.html', title=_('Tag'), posts=pagination.items, pagination=pagination, name=name)


@bp.route('/flagged-post')
@login_required
@permission_required('MODERATE')
def flagged_post():
    query = Post.query_flagged_post()
    pagination = db.paginate(query, page=request.args.get('page', 1, type=int), per_page=current_app.config['POSTS_PER_PAGE'], error_out=False)
    db.session.commit()
    return render_template('flagged_post.html', title=_('Flagged'), posts=pagination.items, pagination=pagination)


@bp.route('/<username>')
def user(username):
    user = User.query_user(username)
    query = user.get_post()
    pagination = db.paginate(query, page=request.args.get('page', 1, type=int), per_page=current_app.config['POSTS_PER_PAGE'], error_out=False)
    age = (datetime.now() - user.birth).days // 365 if user.birth else None

    for post in pagination.items:
        if not post.can_view():
            pagination.items.remove(post)
    return render_template('user.html',  title=_('User') + f" - {user.username }", user=user, posts=pagination.items, pagination=pagination, age=age)


@bp.route('/ping/<username>', methods=['POST'])
@login_required
def ping(username):
    user = User.query_user(username)
    sender = f"{current_user.username}" if request.form.get('pingCheck') else ''
    payload = {"title": f"Ping", "body": f"{request.form.get('body')}", "sender":f"{sender}"}
    utc_offset = request.form.get('utcOffset')
    user.add_notification(name='new_ping', payload=payload, item_id=0, item_type='ping', utc_offset=utc_offset)

    db.session.flush()
    user.put_notification_count()
    db.session.commit()
    return redirect(request.referrer)


@bp.route('/ping-follower', methods=['POST'])
@login_required
def ping_follower():
    query = current_user.followers.select().where(User.last_seen > (datetime.now(timezone.utc) - timedelta(days=10)))
    users = db.session.execute(query).scalars()
    for user in users:
        sender = f"{current_user.username}"
        payload = {"title": f"Ping", "body": f"{request.form.get('body')}", "sender":f"{sender}"}
        utc_offset = request.form.get('utcOffset')        
        user.add_notification(name='new_ping', payload=payload, item_id=0, item_type='ping', utc_offset=utc_offset)
        db.session.flush()
        user.put_notification_count()

    db.session.commit()
    return redirect(request.referrer)


@bp.route('/follow/<username>', methods=['POST'])
@login_required
def follow(username):
    user = User.query_user(username)
    if not user.can_view():
        return {}
# Cannot follow self
    if user == current_user:
        return {}
    current_user.follow(user)
    db.session.commit()
    return {}


@bp.route('/unfollow/<username>', methods=['POST'])
@login_required
def unfollow(username):
    user = User.query_user(username)
# Cannot unfollow self
    if user == current_user:
        return {}
    current_user.unfollow(user)
    db.session.commit()
    return {}


@bp.route('/follower/<username>')
def follower(username):
    user = User.query_user(username)
    if not user.can_view():
        return redirect(url_for('main.user', username=user.username))

    query = user.followers.select().order_by(User.last_seen.desc())
    pagination = db.paginate(query, page=request.args.get('page', 1, type=int), per_page=current_app.config['FOLLOWS_PER_PAGE'], error_out=False)
    return render_template('follower.html',  title=_('Follower') + f" - {user.username }", users=pagination.items, user=user, pagination=pagination)


@bp.route('/following/<username>')
def following(username):
    user = User.query_user(username)
    if not user.can_view():
        return redirect(url_for('main.user', username=user.username))

    query = user.following.select().order_by(User.last_seen.desc())
    pagination = db.paginate(query, page=request.args.get('page', 1, type=int), per_page=current_app.config['FOLLOWS_PER_PAGE'], error_out=False)
    return render_template('following.html',  title=_('Following') + f" - {user.username }", users=pagination.items, user=user, pagination=pagination)


@bp.route('/get-notification')
@login_required
def get_notification():
    since = int(request.args.get('since', 0.0, type=float))
    notifications = current_user.query_notification_since(since)
    try:
        return [{
            'name': n.name,
            'data': n.get_payload()['count'],
            'timestamp': n.timestamp.timestamp()
        } for n in notifications]
    except:
        return {}


@bp.route('/notification', methods=['GET', 'POST'])
@login_required
def notification():
    current_user.last_notification_read_time = datetime.now(timezone.utc)
    db.session.flush()    
    
    query = current_user.query_notification()
    current_user.put_notification_count()
    pagination = db.paginate(query, page=request.args.get('page', 1, type=int), per_page=current_app.config['COMMENTS_PER_PAGE'], error_out=False)
    db.session.commit()
    
    return render_template('notification.html', title=_('Notification') + f" - {current_user.username}", notifications=pagination.items, pagination=pagination)


@bp.route('/del-notification/<int:id>', methods=['POST'])
@login_required
def del_notification(id):
    query = current_user.query_old_notification()
    db.session.execute(current_user.notifications.delete().where(Notification.id == id))
    for q in query:
        q.del_self()

    db.session.flush()
    current_user.put_notification_count()
    db.session.commit()
    return {"count": current_user.notification_count(),}


@bp.route('/edit-account', methods=['GET', 'POST'])
@login_required
def edit_account():
    if request.method == 'POST':
        bucket = 'profile-pics'
        current_user.phone = request.form.get('phone')
        current_user.location = request.form.get('location')
        current_user.banner_flag = request.form.get('bannerFlag')
        current_user.contact_email = request.form.get('contactEmail')
        current_user.about_me = request.form.get('aboutMe')
        current_user.language = g.lang
        current_user.utc_offset = request.form.get('utcOffset')
        current_user.viewer = int(request.form.get('viewer'))
        current_user.song = json.dumps({'name':request.form.get('songName'), 'link': request.form.get('songLink')}) if request.form.get('songName') and request.form.get('songLink') else current_user.song
        current_user.birth = datetime.strptime(request.form.get('birth'), '%Y-%m-%d') if request.form.get('birth') else current_user.birth
        if request.form.get('photoLink') and not request.form.get('delPhoto'):
            current_user.del_photo()
            current_user.photo = request.form.get('photoLink')
        if request.form.get('delPhoto'):
            current_user.del_photo()
        if request.files and request.files['photo'].filename != '':
            f = request.files['photo']
            if f.filename != '' and Photo.allowed_file(f.filename):
                current_user.del_photo()
                f.filename = secure_filename(f.filename)
                name = f"{datetime.now(timezone.utc).strftime('%H%M%S-%f-')}{f.filename}"
                Photo.upload_object(bucket, name, f, 'public-read')
                current_user.photo = f"{Config.SPACES_URL}/{bucket}/{name}"
        db.session.commit()
        response = url_for('main.user', username=current_user.username, _external=True)
        return {
        "redirect": f"{response}",
        }

    min_age = date.today().replace(year=date.today().year - 18)
    return render_template('edit_account.html', title=_('Edit account'), user=current_user, min_age=min_age)


@bp.route('/edit-account-admin/<username>', methods=['GET', 'POST'])
@login_required
@permission_required('MODERATE')
def edit_account_admin(username):
    user = User.query_user(username)
    if current_user == user and not current_user.can('ADMIN', user.utc_offset) and not current_user.can('ROOT'):
        return redirect(url_for('main.user', username=user.username))
    if request.method == 'POST':
        user.about_me = request.form.get('aboutMe')
        user.confirmed = bool(request.form.get('confirmed')) if request.form.get('confirmed') else user.confirmed
        user.verified = bool(request.form.get('verified')) if request.form.get('verified') else user.verified
        user.label = request.form.get('label') if request.form.get('label') else None
        user.viewer = int(request.form.get('viewer'))
        user.birth = None if user.birth and not request.form.get('birth') else user.birth
        utc_time = datetime.now(timezone.utc).strftime('%Y%m%d-%H:%M')
        utc_offset = request.form.get('utcOffset')
        user.editor = f"Edited: {current_user.username}_{utc_time}_utc_{utc_offset}"
        if request.form.get('delPhoto'):
            user.del_photo()
# Admin cannot set a permission above their own
        if not current_user == user:
            if current_user.can('ADMIN', user.utc_offset) or current_user.can('ROOT'):
                user.disabled = bool(request.form.get('disabled', False))
                permission = int(request.form.get('permission'))
                if permission <= current_user.permission:
                    user.set_permission(PermissionEnum(permission).name)
                
        db.session.commit()
        response = url_for('main.user', username=user.username, _external=True)
        return {
        "redirect": f"{response}",
        }

    min_age = date.today().replace(year=date.today().year - 18)
    return render_template('edit_account_admin.html', title=_('Edit account admin') + f" - {user.username}", user=user, min_age=min_age)


@bp.route('/del-account/<username>', methods=['POST'])
@login_required
def del_account(username):
    user = User.query_user(username)
    if current_user.id != user.id and not current_user.can('ADMIN', user.utc_offset) and not current_user.can('ROOT'):
        return redirect(url_for('main.index'))
    elif user.check_password(request.form.get('password', '')) or current_user.check_totp(int(request.form.get('mfaToken', 0))):
        user.del_self()
        db.session.commit()
        return redirect(url_for('main.index'))
    else:
        return redirect(request.referrer)


@bp.route('/inbox')
@login_required
def inbox():
    convo = Conversation.query_mailbox_id()
# Create id list to query
    id_list = []
    for m in convo:
        id_list.append(m)
    query = sa.select(Message).where(Message.id.in_(id_list)).order_by(Message.id.desc())
    messages = db.session.execute(query).scalars()
    current_user.put_message_count()

    db.session.commit()
    return render_template('inbox.html', title=_('Inbox') + f" - {current_user.username}", messages=messages)


@bp.route('/message/<username>')
@login_required
@permission_required('MESSAGE')
def message(username):
    user = User.query_user(username)
    current_user.last_message_read_time = datetime.now(timezone.utc)
    db.session.flush()

# query mailbox and message_id. message_id used in convo loop.
    id_list = list(Conversation.query_message_id(current_user.id, user.id))
    Message.mark_read(id_list)
    db.session.flush()

    current_user.put_message_count()
    messages = Message.query_message_list(id_list)
    db.session.commit()
    return render_template('message.html', title=_('Message'), messages=messages, converser=user)


@bp.route('/send-message/<username>', methods=['POST'])
@login_required
@permission_required('MESSAGE')
def send_message(username):
    user = User.query_user(username)
    utc_offset = request.form.get('utcOffset')
    body = request.form.get('body')[:MaxCharEnum.C_BODY.value]
    msg = Message(sender=current_user, recipient=user, body=Message.encrypt(body), language=g.lang, utc_offset=utc_offset)
    db.session.add(msg)
    db.session.flush()

    if request.files and request.files['photo'].filename != '':
        f = request.files['photo']
        bucket = 'message-pics'
        if f.filename != '' and Photo.allowed_file(f.filename):
            f.filename = secure_filename(f.filename)
            name = f"{uuid.uuid4()}"
            Photo.upload_object(bucket, name, f, 'private')
            msg.set_photo(name)
    convo = Conversation.query_convo(current_user.id, user.id)

    if convo:
# Create entry with existing conversation mailbox number
        new_convo = Conversation(mailbox=convo, message_id=msg.id, sender_id=current_user.id, recipient_id=user.id)
        db.session.add(new_convo)
    else:
        mailbox_id = db.session.execute(sa.func.max(Conversation.mailbox)).scalar()
        mailbox_id = mailbox_id + 1 if mailbox_id else 1
        new_convo = Conversation(mailbox=mailbox_id, message_id=msg.id, sender_id=current_user.id, recipient_id=user.id)
        db.session.add(new_convo)
    utc_offset = request.form.get('utcOffset')
    user.put_message_count()
    db.session.flush()
    message = user.last_message_received()
    db.session.commit()

    return {
        "id": msg.id,
        "body": msg.decrypt(msg.body),
        "timestamp": msg.timestamp,
        "photo": msg.get_url() if msg.get_photo() else None
    }


@bp.route('/del-message/<int:id>', methods=['POST'])
@login_required
def del_message(id):
    message = Message.query_message(id)
    if current_user != message.sender:
        return redirect(request.referrer)
# delete from conversation table
    convo = db.first_or_404(sa.select(Conversation).where(Conversation.message_id == request.form.get('inputId')))
    message.del_message()
    convo.del_conversation()

    db.session.commit()
    return redirect(request.referrer)


@bp.route('/invite-chat', methods=['POST'])
@login_required
def invite_chat():
    name = request.form.get('body').lower()
    user = User.query_user(name, True)
    time = datetime.now(timezone.utc).timestamp() * 1000

    if user:
        payload = {"title": f"Chatii", "body": f"{request.form.get('code')}", "sender":f"{current_user.username}"}
        utc_offset = request.form.get('utcOffset')        
        user.add_notification(name='invite_chat', payload=payload, item_id=0, item_type='chatii', utc_offset=utc_offset)
        db.session.flush()
        user.put_notification_count()
        data = {'name':f"{current_user.username}", 'body': _('invited %(username)s', username=name), 'time':time}
        socketio.emit('message', data, room=session.get('room'))
    else:
        data = {'name':'~', 'body': _('%(username)s - not found', username=name), 'time':time}
        socketio.emit('message', data, room=session.get('room'))

    db.session.commit()
    return {}


@bp.route('/chatii', methods=['GET', 'POST'])
@login_required
def chatii():
    if request.args.get('room'):
        session['name'] = current_user.username    
        session['room'] = request.args.get('room')
        return redirect(url_for('main.chatii_room'))

    if request.method == 'POST':
        name = request.form.get('name') if request.form.get('name') == current_user.username else f"~{request.form.get('name')}~"
        code = request.form.get('code').upper()
        join = request.form.get('join', False)
        create = request.form.get('create', False)
        if not name:
            return render_template('chatii.html', title=_('Chatii'), err_msg=_('Enter name'), code=code, name=name)
        if join and not code:
            return render_template('chatii.html', title=_('Chatii'), err_msg=_('Enter code'), code=code, name=name)
        room = code
        if create:
            room = Chatii.generate_room_code(6)
            Chatii.rooms[room] = {"members": 0, "messages": [], "time": None}
        elif code not in Chatii.rooms:
            return render_template('chatii.html', err_msg=_('not found'), code=code, name=name)

        session['name'] = name
        session['room'] = room
        return redirect(url_for('main.chatii_room'))

    return render_template('chatii.html', title=_('Chatii'))


@bp.route('/chatii-room', methods=['GET', 'POST'])
@login_required
def chatii_room():
    name = session.get('name')
    room = session.get('room')
    if room is None or name is None or room not in Chatii.rooms:
        return redirect(url_for('main.chatii'))
    
    messages = Chatii.rooms[room]['messages'][-5:]
    return render_template('chatii_room.html', title=_('Chat Room'), code=room, messages=messages)


@socketio.on('message')
def socket_message(data):
# Receive message and send to room
    room = session.get('room')
    if room not in Chatii.rooms:
        return
# Timestamp in milliseconds since Unix epoch
    time = datetime.now(timezone.utc).timestamp() * 1000
    content = {
        "name": session.get("name"),
        "body": data["body"],
        "img": data["img"] or None,
        "time": time
    }

    send(content, to=room)
    Chatii.rooms[room]["messages"][-5:]
    Chatii.rooms[room]["messages"].append(content)


@socketio.on('connect')
def socket_connect(auth):
    room = session.get('room')
    name = session.get('name')
    if not room or not name:
        return
    if room not in Chatii.rooms:
        leave_room(room)
        return

    join_room(room)
    Chatii.rooms[room]["members"] += 1
    members = Chatii.rooms[room]["members"]
    time = datetime.now(timezone.utc).timestamp() * 1000
    content = {
        "name": name,
        "body": '\u2795',
        "members": members,
        "time": time
    }
    send(content, to=room)


@socketio.on('disconnect')
def socket_disconnect():
    room = session.get('room')
    name = session.get('name')
    members = 0
    leave_room(room)

    if room in Chatii.rooms:
        Chatii.rooms[room]["members"] -= 1
        members = Chatii.rooms[room]["members"]
        if Chatii.rooms[room]["members"] < 1:
            del Chatii.rooms[room]
    time = datetime.now(timezone.utc).timestamp() * 1000
    content = {
        "name": name,
        "body": '\u2796',
        "members": members,
        "time": time
    }    
    send(content, to=room)


@bp.route('/about')
def about():
    return render_template('about.html', title=_('About'))


@bp.route('/contact')
def contact():
    return render_template('contact.html', title=_('Contact'))


@bp.route('/promote')
def promote():
    return render_template('promote.html', title=_('Promote'))


@bp.route('/wisdom')
def wisdom():
    return render_template('wisdom.html', title=_('Wisdom'))


@bp.route('/humans.txt')
def humans_txt():
    return send_from_directory(current_app.static_folder, 'humans.txt')


@bp.route('/robots.txt')
def robots_txt():
    return send_from_directory(current_app.static_folder, 'robots.txt')


