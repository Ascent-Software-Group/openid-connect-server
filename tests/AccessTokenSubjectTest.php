<?php

namespace IdaasTests;

use IdaasTests\Stubs\AccessTokenEntity;
use League\OAuth2\Server\CryptKey;
use LeagueTests\Stubs\ClientEntity;
use PHPUnit\Framework\TestCase;

class AccessTokenSubjectTest extends TestCase
{
    public function testTokenWithoutUserHasEmptySubject()
    {
        $this->assertSame('', $this->subjectOf($this->accessToken(null)));
    }

    public function testTokenWithUserHasUserIdAsSubject()
    {
        $this->assertSame('42', $this->subjectOf($this->accessToken('42')));
    }

    private function accessToken(?string $userIdentifier): AccessTokenEntity
    {
        $client = new ClientEntity();
        $client->setIdentifier('client-1');

        $accessToken = new AccessTokenEntity();
        $accessToken->setIdentifier('token-1');
        $accessToken->setClient($client);
        $accessToken->setExpiryDateTime(new \DateTimeImmutable('+1 hour'));
        $accessToken->setPrivateKey(new CryptKey('file://' . __DIR__ . '/../vendor/league/oauth2-server/tests/Stubs/private.key'));

        if ($userIdentifier !== null) {
            $accessToken->setUserIdentifier($userIdentifier);
        }

        return $accessToken;
    }

    private function subjectOf(AccessTokenEntity $accessToken): string
    {
        $payload = explode('.', $accessToken->toString())[1];

        return json_decode(base64_decode(strtr($payload, '-_', '+/')), true)['sub'];
    }
}
