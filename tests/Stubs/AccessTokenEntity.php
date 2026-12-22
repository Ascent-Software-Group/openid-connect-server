<?php

namespace IdaasTests\Stubs;

use Idaas\OpenID\Entities\AccessTokenEntityInterface;
use Idaas\OpenID\Entities\Traits\AccessTokenTrait;
use League\OAuth2\Server\Entities\Traits\EntityTrait;
use League\OAuth2\Server\Entities\Traits\TokenEntityTrait;

class AccessTokenEntity implements AccessTokenEntityInterface
{
    use AccessTokenTrait;
    use TokenEntityTrait;
    use EntityTrait;

    public function getClaims()
    {
        return [];
    }
}
