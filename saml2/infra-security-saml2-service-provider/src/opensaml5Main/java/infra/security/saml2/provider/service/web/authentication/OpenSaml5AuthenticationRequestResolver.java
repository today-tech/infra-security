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

package infra.security.saml2.provider.service.web.authentication;

import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.opensaml.saml.saml2.core.AuthnRequest;
import infra.core.conversion.Converter;
import infra.util.Assert;

import java.time.Clock;
import java.time.Instant;
import java.util.function.Consumer;

import infra.security.saml2.provider.service.authentication.AbstractSaml2AuthenticationRequest;
import infra.security.saml2.provider.service.registration.RelyingPartyRegistration;
import infra.security.saml2.provider.service.registration.RelyingPartyRegistrationRepository;
import infra.security.saml2.provider.service.web.RelyingPartyRegistrationResolver;
import infra.security.web.util.matcher.RequestMatcher;
import infra.web.ServerHttpExchange;

/**
 * A strategy for resolving a SAML 2.0 Authentication Request from the
 * {@link ServerHttpExchange} using OpenSAML.
 *
 * @author Josh Cummings
 */
@NullMarked
public final class OpenSaml5AuthenticationRequestResolver implements Saml2AuthenticationRequestResolver {

  private final BaseOpenSamlAuthenticationRequestResolver delegate;

  /**
   * Construct an {@link OpenSaml5AuthenticationRequestResolver}
   *
   * @param registrations a repository for relying and asserting party configuration
   */
  public OpenSaml5AuthenticationRequestResolver(RelyingPartyRegistrationRepository registrations) {
    this.delegate = new BaseOpenSamlAuthenticationRequestResolver((request, id) -> {
      if (id == null) {
        return null;
      }
      return registrations.findByRegistrationId(id);
    }, new OpenSaml5Template());
  }

  /**
   * Construct a {@link OpenSaml5AuthenticationRequestResolver}
   */
  public OpenSaml5AuthenticationRequestResolver(RelyingPartyRegistrationResolver relyingPartyRegistrationResolver) {
    this.delegate = new BaseOpenSamlAuthenticationRequestResolver(relyingPartyRegistrationResolver,
            new OpenSaml5Template());
  }

  @Override
  public <T extends AbstractSaml2AuthenticationRequest> @Nullable T resolve(ServerHttpExchange request) {
    return this.delegate.resolve(request);
  }

  /**
   * Set a {@link Consumer} for modifying the OpenSAML {@link AuthnRequest}
   *
   * @param contextConsumer a consumer that accepts an {@link AuthnHttpContext}
   */
  public void setAuthnRequestCustomizer(Consumer<AuthnHttpContext> contextConsumer) {
    Assert.notNull(contextConsumer, "contextConsumer is required");
    this.delegate.setParametersConsumer(
            (parameters) -> contextConsumer.accept(new AuthnHttpContext(parameters.getRequest(),
                    parameters.getRelyingPartyRegistration(), parameters.getAuthnRequest())));
  }

  /**
   * Set the {@link RequestMatcher} to use for setting the
   * {@link BaseOpenSamlAuthenticationRequestResolver#setRequestMatcher(RequestMatcher)}
   * (RequestMatcher)}
   *
   * @param requestMatcher the {@link RequestMatcher} to identify authentication
   * requests.
   */
  public void setRequestMatcher(RequestMatcher requestMatcher) {
    Assert.notNull(requestMatcher, "requestMatcher is required");
    this.delegate.setRequestMatcher(requestMatcher);
  }

  /**
   * Use this {@link Clock} for generating the issued {@link Instant}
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
  public void setRelayStateResolver(Converter<ServerHttpExchange, @Nullable String> relayStateResolver) {
    Assert.notNull(relayStateResolver, "relayStateResolver is required");
    this.delegate.setRelayStateResolver(relayStateResolver);
  }

  public static final class AuthnHttpContext {

    private final ServerHttpExchange request;

    private final RelyingPartyRegistration registration;

    private final AuthnRequest authnRequest;

    public AuthnHttpContext(ServerHttpExchange request, RelyingPartyRegistration registration,
            AuthnRequest authnRequest) {
      this.request = request;
      this.registration = registration;
      this.authnRequest = authnRequest;
    }

    public ServerHttpExchange getRequest() {
      return this.request;
    }

    public RelyingPartyRegistration getRelyingPartyRegistration() {
      return this.registration;
    }

    public AuthnRequest getAuthnRequest() {
      return this.authnRequest;
    }

  }

}
