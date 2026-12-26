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

package infra.security.oauth2.client.web.method.annotation;

import org.jspecify.annotations.Nullable;

import infra.core.MethodParameter;
import infra.core.annotation.AnnotatedElementUtils;
import infra.security.authentication.AnonymousAuthenticationToken;
import infra.security.core.Authentication;
import infra.security.core.authority.AuthorityUtils;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.context.SecurityContextHolderStrategy;
import infra.security.oauth2.client.OAuth2AuthorizeRequest;
import infra.security.oauth2.client.OAuth2AuthorizedClient;
import infra.security.oauth2.client.OAuth2AuthorizedClientManager;
import infra.security.oauth2.client.annotation.RegisteredOAuth2AuthorizedClient;
import infra.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import infra.security.oauth2.client.registration.ClientRegistrationRepository;
import infra.security.oauth2.client.web.DefaultOAuth2AuthorizedClientManager;
import infra.security.oauth2.client.web.OAuth2AuthorizedClientRepository;
import infra.util.Assert;
import infra.util.StringUtils;
import infra.web.ServerHttpExchange;
import infra.web.handler.method.HandlerParameter;
import infra.web.handler.method.ParameterResolvingStrategy;

/**
 * An implementation of a {@link ParameterResolvingStrategy} that is capable of
 * resolving a method parameter to an argument value of type
 * {@link OAuth2AuthorizedClient}.
 *
 * <p>
 * For example: <pre>
 * &#64;Controller
 * public class MyController {
 *     &#64;GetMapping("/authorized-client")
 *     public String authorizedClient(@RegisteredOAuth2AuthorizedClient("login-client") OAuth2AuthorizedClient authorizedClient) {
 *         // do something with authorizedClient
 *     }
 * }
 * </pre>
 *
 * @author Joe Grandja
 * @see RegisteredOAuth2AuthorizedClient
 */
public final class OAuth2AuthorizedClientArgumentResolver implements ParameterResolvingStrategy {

  private static final Authentication ANONYMOUS_AUTHENTICATION = new AnonymousAuthenticationToken("anonymous",
          "anonymousUser", AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS"));

  private SecurityContextHolderStrategy securityContextHolderStrategy = SecurityContextHolder.getContextHolderStrategy();

  private final OAuth2AuthorizedClientManager authorizedClientManager;

  /**
   * Constructs an {@code OAuth2AuthorizedClientArgumentResolver} using the provided
   * parameters.
   *
   * @param authorizedClientManager the {@link OAuth2AuthorizedClientManager} which
   * manages the authorized client(s)
   */
  public OAuth2AuthorizedClientArgumentResolver(OAuth2AuthorizedClientManager authorizedClientManager) {
    Assert.notNull(authorizedClientManager, "authorizedClientManager is required");
    this.authorizedClientManager = authorizedClientManager;
  }

  /**
   * Constructs an {@code OAuth2AuthorizedClientArgumentResolver} using the provided
   * parameters.
   *
   * @param clientRegistrationRepository the repository of client registrations
   * @param authorizedClientRepository the repository of authorized clients
   */
  public OAuth2AuthorizedClientArgumentResolver(ClientRegistrationRepository clientRegistrationRepository,
          OAuth2AuthorizedClientRepository authorizedClientRepository) {
    Assert.notNull(clientRegistrationRepository, "clientRegistrationRepository is required");
    Assert.notNull(authorizedClientRepository, "authorizedClientRepository is required");
    this.authorizedClientManager = new DefaultOAuth2AuthorizedClientManager(clientRegistrationRepository,
            authorizedClientRepository);
  }

  @Override
  public boolean supportsParameter(HandlerParameter resolvable) {
    Class<?> parameterType = resolvable.getParameterType();
    return (OAuth2AuthorizedClient.class.isAssignableFrom(parameterType) && (AnnotatedElementUtils
            .findMergedAnnotation(resolvable.getMethodParameter(), RegisteredOAuth2AuthorizedClient.class) != null));
  }

  @Override
  public @Nullable Object resolveArgument(ServerHttpExchange context, HandlerParameter resolvable) {
    String clientRegistrationId = this.resolveClientRegistrationId(resolvable.getMethodParameter());
    if (StringUtils.isEmpty(clientRegistrationId)) {
      throw new IllegalArgumentException("Unable to resolve the Client Registration Identifier. "
              + "It must be provided via @RegisteredOAuth2AuthorizedClient(\"client1\") or "
              + "@RegisteredOAuth2AuthorizedClient(registrationId = \"client1\").");
    }
    Authentication principal = this.securityContextHolderStrategy.getContext().getAuthentication();
    if (principal == null) {
      principal = ANONYMOUS_AUTHENTICATION;
    }
    OAuth2AuthorizeRequest authorizeRequest = OAuth2AuthorizeRequest
            .withClientRegistrationId(clientRegistrationId)
            .principal(principal)
            .attribute(ServerHttpExchange.class.getName(), context)
            .build();
    return this.authorizedClientManager.authorize(authorizeRequest);
  }

  private @Nullable String resolveClientRegistrationId(MethodParameter parameter) {
    var authorizedClientAnnotation = AnnotatedElementUtils.findMergedAnnotation(parameter.getParameter(), RegisteredOAuth2AuthorizedClient.class);
    if (authorizedClientAnnotation == null) {
      return null;
    }
    Authentication principal = this.securityContextHolderStrategy.getContext().getAuthentication();
    if (StringUtils.isNotEmpty(authorizedClientAnnotation.registrationId())) {
      return authorizedClientAnnotation.registrationId();
    }
    if (StringUtils.isNotEmpty(authorizedClientAnnotation.value())) {
      return authorizedClientAnnotation.value();
    }
    if (principal != null && OAuth2AuthenticationToken.class.isAssignableFrom(principal.getClass())) {
      return ((OAuth2AuthenticationToken) principal).getAuthorizedClientRegistrationId();
    }
    return null;
  }

  /**
   * Sets the {@link SecurityContextHolderStrategy} to use. The default action is to use
   * the {@link SecurityContextHolderStrategy} stored in {@link SecurityContextHolder}.
   *
   */
  public void setSecurityContextHolderStrategy(SecurityContextHolderStrategy securityContextHolderStrategy) {
    Assert.notNull(securityContextHolderStrategy, "securityContextHolderStrategy is required");
    this.securityContextHolderStrategy = securityContextHolderStrategy;
  }

}
