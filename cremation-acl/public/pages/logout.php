<?php
declare(strict_types=1);

use Cremation\Security;

Security::logout();
header('Location: ?r=login');
exit;
