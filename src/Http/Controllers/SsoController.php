<?php

declare(strict_types=1);

namespace Thijssensoftware\IdClient\Http\Controllers;

use GuzzleHttp\Exception\ClientException;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Http\RedirectResponse;
use Illuminate\Routing\Controller;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Str;
use Laravel\Socialite\Contracts\Factory as Socialite;
use Laravel\Socialite\Contracts\User as SocialiteUser;
use Laravel\Socialite\Two\InvalidStateException;
use Symfony\Component\HttpFoundation\Response;
use Thijssensoftware\IdClient\Exceptions\AccessDeniedException;
use Thijssensoftware\IdClient\Exceptions\StepUpFailedException;
use Thijssensoftware\IdClient\Http\Middleware\EnsureSsoSessionIsActive;
use Thijssensoftware\IdClient\StepUp;

class SsoController extends Controller
{
    public function __construct(private readonly Socialite $socialite) {}

    public function redirect(): mixed
    {
        return $this->socialite->driver('thijssensoftware')->redirect();
    }

    public function callback(): RedirectResponse
    {
        // ID sends an error, such as access_denied, back without a code, and
        // exchanging that would only fail at the token endpoint.
        abort_if(request()->has('error'), Response::HTTP_FORBIDDEN, 'Thijssensoftware ID did not complete the sign-in. Please try signing in again.');

        $stepUp = $this->pendingStepUp();

        try {
            $idUser = $this->socialite->driver('thijssensoftware')->user();
        } catch (AccessDeniedException $e) {
            abort(Response::HTTP_FORBIDDEN, $e->getMessage());
        } catch (InvalidStateException|ClientException) {
            // A refreshed or double-clicked callback, a sign-in started in another
            // tab, or a code ID has already redeemed. Not sent back to ID on its
            // own: a browser that drops the session cookie would loop forever.
            abort(Response::HTTP_FORBIDDEN, 'This sign-in expired or was already used. Please try signing in again.');
        }

        $subject = $this->resolveSubject($idUser);

        abort_if($subject === null, Response::HTTP_FORBIDDEN, 'Thijssensoftware ID did not identify you. Please try signing in again.');

        $authTime = is_array($stepUp) ? $this->verifyStepUp($stepUp, $subject, $idUser) : null;

        $user = $this->resolveUser($idUser, $subject);

        abort_if($user === null, Response::HTTP_FORBIDDEN, 'No account for this user.');

        Auth::guard(config('id-client.guard'))->login($user, remember: true);

        // Stamped so EnsureSsoSessionIsActive can tell a session established
        // before a back-channel logout from one established after it.
        session([EnsureSsoSessionIsActive::AUTHENTICATED_AT => Carbon::now()->getTimestamp()]);

        session()->forget(StepUp::AUTH_TIME);

        if ($authTime !== null) {
            session([StepUp::AUTH_TIME => ['at' => $authTime, 'sub' => $subject]]);
        }

        // Kept so EstateLogout can prove to ID whose session is ending. It
        // lives and dies with this session.
        session(['id_client.access_token' => $idUser->token ?? null]);

        return redirect()->intended(config('id-client.home'));
    }

    /**
     * Only the callback of the flow that started the step-up may spend it, so a
     * plain sign-in in another tab neither consumes it nor is checked against it.
     *
     * @return array<mixed>|null
     */
    private function pendingStepUp(): ?array
    {
        $stepUp = session(StepUp::REQUEST);
        $state = request()->input('state');

        if (! is_array($stepUp) || ! is_string($state) || ! is_string($stepUp['state'] ?? null) || ! hash_equals($stepUp['state'], $state)) {
            return null;
        }

        session()->forget(StepUp::REQUEST);

        return $stepUp;
    }

    /**
     * @param  array<mixed>  $stepUp
     */
    private function verifyStepUp(array $stepUp, string $subject, SocialiteUser $idUser): int
    {
        $maxAge = $stepUp['max_age'] ?? null;
        $idpId = $stepUp['idp_id'] ?? null;

        try {
            abort_unless(is_int($maxAge) && is_string($idpId), Response::HTTP_FORBIDDEN, 'Step-up request was lost.');

            return StepUp::complete(['max_age' => $maxAge, 'idp_id' => $idpId], $subject, $idUser->id_token ?? null);
        } catch (StepUpFailedException $e) {
            abort(Response::HTTP_FORBIDDEN, $e->getMessage());
        }
    }

    private function resolveUser(SocialiteUser $idUser, string $subject): ?Authenticatable
    {
        /** @var class-string<Model&Authenticatable> $model */
        $model = config('id-client.user_model');

        $email = $this->resolveEmail($idUser);

        $unverified = $this->hasUnverifiedEmail($idUser);

        $user = $model::query()->where('idp_id', $subject)->first()
            ?? ($unverified ? null : $this->findByEmail($model, $email));

        if ($user === null) {
            // Without an email there is nothing to provision against: the column is
            // required, and it is the only identifier besides the idp id we just failed
            // to match on. An email ID has not verified is no identifier at all.
            if (! config('id-client.provision') || $email === null || $unverified) {
                return null;
            }

            $user = new $model;
        }

        $user->forceFill([
            'idp_id' => $subject,
            'name' => $this->resolveName($idUser, $user->name, $email, $subject),
            'email' => $unverified ? $user->email : ($email ?? $user->email),
        ])->save();

        return $user;
    }

    /**
     * A missing subject passed to the query builder would compile to `where idp_id
     * is null` and sign the visitor in as the first local account not yet linked to
     * ID. Anything but a non-empty string or an integer therefore counts as absent,
     * and an integer is passed on as a string, the column's type.
     */
    private function resolveSubject(SocialiteUser $idUser): ?string
    {
        $subject = $idUser->getId();

        if (is_int($subject)) {
            return (string) $subject;
        }

        return is_string($subject) && $subject !== '' ? $subject : null;
    }

    /**
     * An id server that sends no email leaves nothing to match a local account on.
     * Passing that null to the query builder would compile to `where email is null`
     * and match an unrelated account, so absent is represented as null and never
     * reaches a query.
     */
    private function resolveEmail(SocialiteUser $idUser): ?string
    {
        $email = $idUser->getEmail();

        return $email === null || $email === '' ? null : $email;
    }

    /**
     * Only an explicit boolean false counts. An id server that sends nothing, null
     * or any other type is treated as before the claim existed, so older servers
     * keep working.
     */
    private function hasUnverifiedEmail(SocialiteUser $idUser): bool
    {
        return ($idUser->email_verified ?? null) === false;
    }

    /**
     * Only an account no ID identity has claimed yet may be adopted on email. One
     * already linked to another subject belongs to that person, whatever email it
     * still carries: a stale copy of an address they have since left at ID must not
     * hand their account to whoever registers that address next.
     *
     * @param  class-string<Model&Authenticatable>  $model
     */
    private function findByEmail(string $model, ?string $email): ?Authenticatable
    {
        if ($email === null) {
            return null;
        }

        $user = $model::query()->where('email', $email)->first();

        abort_if(
            $user !== null && $user->getAttribute('idp_id') !== null,
            Response::HTTP_FORBIDDEN,
            'This email belongs to an account linked to a different Thijssensoftware ID.',
        );

        return $user;
    }

    /**
     * The users table requires a name, and a user being provisioned for the first time
     * has no local one to fall back to, so derive one rather than writing null.
     */
    private function resolveName(SocialiteUser $idUser, ?string $current, ?string $email, string $subject): string
    {
        return $idUser->getName()
            ?: $current
            ?: Str::before((string) $email, '@')
            ?: $subject;
    }
}
