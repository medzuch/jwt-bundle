<?php

declare(strict_types=1);

namespace Medzuch\JwtBundle\Security\Authorization;

use Medzuch\JwtBundle\Security\User\ProvidesScopes;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Core\Authorization\Voter\Voter;

/**
 * Answers `SCOPE_x` checks — `#[IsGranted('SCOPE_users.write')]`,
 * `is_granted('SCOPE_read')` — from the scopes the token granted. README
 * "Scopes" has why they stay their own namespace instead of becoming roles.
 *
 * Two answers that are decisions rather than defaults. A user carrying no
 * scopes is denied rather than passed over: "this user has no such scope" is an
 * answer, and under the affirmative strategy a voter of the application's own
 * can still grant. And the bare `SCOPE_` is answered, and denied — no token
 * grants the empty scope, and an attribute nothing else will answer is better
 * refused than left to the access decision manager's default.
 *
 * @extends Voter<string, mixed>
 *
 * @internal
 */
final class ScopeVoter extends Voter
{
    public const PREFIX = 'SCOPE_';

    public function supportsAttribute(string $attribute): bool
    {
        return str_starts_with($attribute, self::PREFIX);
    }

    protected function supports(string $attribute, mixed $subject): bool
    {
        return $this->supportsAttribute($attribute);
    }

    /**
     * The fourth parameter is Symfony 8's `?Vote $vote = null`, which 7.4
     * carries commented out and 6.4 does not have at all — the class itself
     * arrived in 7.3. Typed `mixed` so one signature satisfies all three: a
     * wider parameter type is what overriding allows, and naming the class
     * would be a type that does not exist on the oldest supported line.
     *
     * The wider type closes nothing: `$vote instanceof Vote` is false rather
     * than fatal where the class is absent, so a reason for the denial can be
     * added later without a version-conditional branch.
     *
     * @param mixed $vote Symfony's `?Vote` where it exists. Stated here so static analysis does not
     *                    inherit the parent's `Vote|null`. From Symfony 8.2 that class uses
     *                    `public private(set)`, which PHPStan will not reflect while its analysis
     *                    window still includes PHP 8.3.
     */
    protected function voteOnAttribute(string $attribute, mixed $subject, TokenInterface $token, mixed $vote = null): bool
    {
        $user = $token->getUser();

        if (!$user instanceof ProvidesScopes) {
            return false;
        }

        return in_array(substr($attribute, strlen(self::PREFIX)), $user->scopes(), true);
    }
}
