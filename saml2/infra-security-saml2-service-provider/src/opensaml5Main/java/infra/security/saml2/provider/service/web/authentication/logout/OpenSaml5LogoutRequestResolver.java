/*
 * Copyright 2004-present the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package infra.security.saml2.provider.service.web.authentication.logout;

import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.opensaml.saml.saml2.core.LogoutRequest;
import infra.core.conversion.Converter;
import infra.util.Assert;

import java.time.Clock;
import java.time.Instant;
import java.util.function.Consumer;

import infra.security.core.Authentication;
import infra.security.saml2.provider.service.authentication.logout.Saml2LogoutRequest;
import infra.security.saml2.provider.service.registration.RelyingPartyRegistration;
import infra.security.saml2.provider.service.registration.RelyingPartyRegistrationRepository;
import infra.security.saml2.provider.service.web.RelyingPartyRegistrationResolver;
import infra.web.ServerHttpExchange;

/**
 * A {@link Saml2LogoutRequestResolver} for resolving SAML 2.0 Logout Requests with
 * OpenSAML 5
 *
 * @author Josh Cummings
 * @author Gerhard Haege
 */
@NullMarked
public final class OpenSaml5LogoutRequestResolver implements Saml2LogoutRequestResolver {

  private final BaseOpenSamlLogoutRequestResolver delegate;

  public OpenSaml5LogoutRequestResolver(RelyingPartyRegistrationRepository registrations) {
    this((request, id) -> {
      if (id == null) {
        return null;
      }
      return registrations.findByRegistrationId(id);
    });
  }

  /**
   * Construct a {@link OpenSaml5LogoutRequestResolver}
   */
  public OpenSaml5LogoutRequestResolver(RelyingPartyRegistrationResolver relyingPartyRegistrationResolver) {
    this.delegate = new BaseOpenSamlLogoutRequestResolver(relyingPartyRegistrationResolver,
            new OpenSaml5Template());
  }

  /**
   * {@inheritDoc}
   */
  @Override
  public @Nullable Saml2LogoutRequest resolve(ServerHttpExchange request, Authentication authentication) {
    return this.delegate.resolve(request, authentication);
  }

  /**
   * Set a {@link Consumer} for modifying the OpenSAML {@link LogoutRequest}
   *
   * @param parametersConsumer a consumer that accepts an
   * {@link LogoutRequestParameters}
   */
  public void setParametersConsumer(Consumer<LogoutRequestParameters> parametersConsumer) {
    Assert.notNull(parametersConsumer, "parametersConsumer is required");
    this.delegate
            .setParametersConsumer((parameters) -> parametersConsumer.accept(new LogoutRequestParameters(parameters)));
  }

  /**
   * Use this {@link Clock} for determining the issued {@link Instant}
   *
   * @param clock the {@link Clock} to use
   */
  public void setClock(Clock clock) {
    Assert.notNull(clock, "clock is required");
    this.delegate.setClock(clock);
  }

  /**
   * Use this {@link Converter} to compute the RelayState
   *
   * @param relayStateResolver the {@link Converter} to use
   */
  public void setRelayStateResolver(Converter<ServerHttpExchange, String> relayStateResolver) {
    Assert.notNull(relayStateResolver, "relayStateResolver is required");
    this.delegate.setRelayStateResolver(relayStateResolver);
  }

  public static final class LogoutRequestParameters {

    private final ServerHttpExchange request;

    private final RelyingPartyRegistration registration;

    private final Authentication authentication;

    private final LogoutRequest logoutRequest;

    public LogoutRequestParameters(ServerHttpExchange request, RelyingPartyRegistration registration,
            Authentication authentication, LogoutRequest logoutRequest) {
      this.request = request;
      this.registration = registration;
      this.authentication = authentication;
      this.logoutRequest = logoutRequest;
    }

    LogoutRequestParameters(BaseOpenSamlLogoutRequestResolver.LogoutRequestParameters parameters) {
      this(parameters.getRequest(), parameters.getRelyingPartyRegistration(), parameters.getAuthentication(),
              parameters.getLogoutRequest());
    }

    public ServerHttpExchange getRequest() {
      return this.request;
    }

    public RelyingPartyRegistration getRelyingPartyRegistration() {
      return this.registration;
    }

    public Authentication getAuthentication() {
      return this.authentication;
    }

    public LogoutRequest getLogoutRequest() {
      return this.logoutRequest;
    }

  }

}
