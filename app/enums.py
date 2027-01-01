from enum import Enum

class PermissionEnum(Enum):
    READ = 1
    COMMENT = 2
    MESSAGE = 4
    WRITE = 8
    MODERATE = 16
    ADMIN = 32
    ROOT = 64

class ViewerEnum(Enum):
    PUBLIC = 1
    USER = 2
    FOLLOWER = 4

class FlagEnum(Enum):
    NSFW = 1
    SPAM = 2

class MaxCharEnum(Enum):
    USERNAME = 16
    EMAIL = 254
    ABOUT_ME = 500
    PHOTO = 200
    SONG = 128
    LANGUAGE = 16
    LABEL = 8
    EDITOR = 40
#    LOCATION = 200
#    PHONE = 32
#    BANNER_FLAG = 32
#    TOKEN = 16
    P_TITLE = 300
    P_BODY = 40000
    C_BODY = 10000
    TAG = 32
    N_NAME = 100
    N_ITEM_TYPE = 32

