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

package infra.security.oauth2.server.resource.web.reactive.function.client;

import org.jspecify.annotations.Nullable;

import java.util.Map;

import infra.security.core.Authentication;
import infra.security.oauth2.core.OAuth2Token;
import infra.util.Assert;
import infra.webclient.ClientRequest;
import infra.webclient.ClientResponse;
import infra.webclient.ExchangeFilterFunction;
import infra.webclient.ExchangeFunction;
import reactor.core.publisher.Mono;
import reactor.util.context.Context;

/**
 * An {@link ExchangeFilterFunction} that adds the
 * <a href="https://tools.ietf.org/html/rfc6750#section-1.2" target="_blank">Bearer
 * Token</a> from an existing {@link OAuth2Token} tied to the current
 * {@link Authentication}.
 * <p>
 * Suitable for Servlet applications, applying it to a typical
 * {@link infra.webclient.WebClient} configuration:
 *
 * <pre>
 *
 *  &#64;Bean
 *  WebClient webClient() {
 *      ServletBearerExchangeFilterFunction bearer = new ServletBearerExchangeFilterFunction();
 *      return WebClient.builder()
 *              .filter(bearer).build();
 *  }
 * </pre>
 *
 * To locate the bearer token, this looks in the Reactor {@link Context} for a key of type
 * {@link Authentication}.
 *
 * @author Josh Cummings
 */
public final class ServletBearerExchangeFilterFunction implements ExchangeFilterFunction {

  static final String SECURITY_REACTOR_CONTEXT_ATTRIBUTES_KEY = "infra.security.SECURITY_CONTEXT_ATTRIBUTES";

  @Override
  public Mono<ClientResponse> filter(ClientRequest request, ExchangeFunction next) {
    return oauth2Token().map((token) -> bearer(request, token))
            .defaultIfEmpty(request)
            .flatMap(next::exchange);
  }

  private Mono<OAuth2Token> oauth2Token() {
    return Mono.deferContextual(Mono::just)
            .cast(Context.class)
            .flatMap(this::currentAuthentication)
            .filter((authentication) -> authentication.getCredentials() != null
                    && authentication.getCredentials() instanceof OAuth2Token)
            .map((authentication) -> {
              Object credentials = authentication.getCredentials();
              Assert.notNull(credentials, "credentials is required");
              return (OAuth2Token) credentials;
            });
  }

  private Mono<Authentication> currentAuthentication(Context ctx) {
    return Mono.justOrEmpty(getAttribute(ctx, Authentication.class));
  }

  private <T> @Nullable T getAttribute(Context ctx, Class<T> clazz) {
    // NOTE: SecurityReactorContextConfiguration.SecurityReactorContextSubscriber adds
    // this key
    if (!ctx.hasKey(SECURITY_REACTOR_CONTEXT_ATTRIBUTES_KEY)) {
      return null;
    }
    Map<Class<T>, T> attributes = ctx.get(SECURITY_REACTOR_CONTEXT_ATTRIBUTES_KEY);
    return attributes.get(clazz);
  }

  private ClientRequest bearer(ClientRequest request, OAuth2Token token) {
    return ClientRequest.from(request)
            .headers((headers) -> headers.setBearerAuth(token.getTokenValue()))
            .build();
  }

}
