from .base import BaseChecker
from .auth_checks import MongoAuthChecker
from .encryption_checks import MongoEncryptionChecker
from .network_checks import MongoNetworkChecker
from .authz_checks import MongoAuthzChecker
from .logging_checks import MongoLoggingChecker
from .container_checks import MongoContainerChecker

ALL_CHECKERS = [
    MongoAuthChecker,
    MongoEncryptionChecker,
    MongoNetworkChecker,
    MongoAuthzChecker,
    MongoLoggingChecker,
    MongoContainerChecker,
]
