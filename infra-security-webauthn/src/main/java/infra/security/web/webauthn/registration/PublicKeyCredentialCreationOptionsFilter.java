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

// Modifications Copyright 2026 - 2027 the TODAY authors.

package infra.security.web.webauthn.registration;

import java.util.function.Supplier;

import infra.http.HttpHeaders;
import infra.http.HttpMethod;
import infra.http.HttpStatus;
import infra.http.MediaType;
import infra.http.converter.HttpMessageConverter;
import infra.http.converter.json.JacksonJsonHttpMessageConverter;
import infra.util.Assert;
import infra.security.authorization.AuthenticatedAuthorizationManager;
import infra.security.authorization.AuthorizationManager;
import infra.security.authorization.AuthorizationResult;
import infra.security.core.Authentication;
import infra.security.core.context.SecurityContext;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.context.SecurityContextHolderStrategy;
import infra.security.web.util.matcher.PathPatternRequestMatcher;
import infra.security.web.util.matcher.RequestMatcher;
import infra.security.web.webauthn.api.PublicKeyCredentialCreationOptions;
import infra.security.web.webauthn.jackson.WebauthnJacksonModule;
import infra.security.web.webauthn.management.ImmutablePublicKeyCredentialCreationOptionsRequest;
import infra.security.web.webauthn.management.WebAuthnRelyingPartyOperations;
import infra.web.Filter;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;
import tools.jackson.databind.json.JsonMapper;

/**
 * A {@link infra.web.Filter} that renders the
 * {@link PublicKeyCredentialCreationOptions} for <a href=
 * "https://w3c.github.io/webappsec-credential-management/#dom-credentialscontainer-create">creating</a>
 * a new credential.
 *
 * @author DingHao
 */
public class PublicKeyCredentialCreationOptionsFilter implements Filter {

  private PublicKeyCredentialCreationOptionsRepository repository = new HttpSessionPublicKeyCredentialCreationOptionsRepository();

  private SecurityContextHolderStrategy securityContextHolderStrategy = SecurityContextHolder
          .getContextHolderStrategy();

  private RequestMatcher matcher = PathPatternRequestMatcher.withDefaults()
          .matcher(HttpMethod.POST, "/webauthn/register/options").withinApplication();

  private AuthorizationManager<ServerHttpExchange> authorization = AuthenticatedAuthorizationManager.authenticated();

  private final WebAuthnRelyingPartyOperations rpOperations;

  private HttpMessageConverter<Object> converter = new JacksonJsonHttpMessageConverter(
          JsonMapper.builder().addModule(new WebauthnJacksonModule()).build());

  /**
   * Creates a new instance.
   *
   * @param rpOperations the {@link WebAuthnRelyingPartyOperations} to use. Cannot be
   * null.
   */
  public PublicKeyCredentialCreationOptionsFilter(WebAuthnRelyingPartyOperations rpOperations) {
    Assert.notNull(rpOperations, "rpOperations is required");
    this.rpOperations = rpOperations;
  }

  /**
   * Sets the {@link RequestMatcher} used to trigger this filter.
   * <p>
   * By default, the {@link RequestMatcher} is {@code POST /webauthn/register/options}.
   *
   * @param requestMatcher the {@link RequestMatcher} to use
   */
  public void setRequestMatcher(RequestMatcher requestMatcher) {
    Assert.notNull(requestMatcher, "requestMatcher is required");
    this.matcher = requestMatcher;
  }

  @Override
  public void doFilter(ServerHttpExchange request, FilterChain chain) throws Exception {
    if (!this.matcher.matches(request)) {
      chain.doFilter(request);
      return;
    }

    Supplier<SecurityContext> context = this.securityContextHolderStrategy.getDeferredContext();
    Supplier<Authentication> authentication = () -> context.get().getAuthentication();
    AuthorizationResult result = this.authorization.authorize(authentication, request);
    if (result == null || !result.isGranted()) {
      request.setStatus(HttpStatus.BAD_REQUEST);
      return;
    }
    PublicKeyCredentialCreationOptions options = this.rpOperations.createPublicKeyCredentialCreationOptions(
            new ImmutablePublicKeyCredentialCreationOptionsRequest(authentication.get()));
    this.repository.save(request, options);
    request.setStatus(HttpStatus.OK);
    request.setHeader(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_JSON_VALUE);
    this.converter.write(options, MediaType.APPLICATION_JSON, request.asHttpOutputMessage());
  }

  /**
   * Sets the {@link PublicKeyCredentialCreationOptionsRepository} to use. The default
   * is {@link HttpSessionPublicKeyCredentialCreationOptionsRepository}.
   *
   * @param creationOptionsRepository the
   * {@link PublicKeyCredentialCreationOptionsRepository} to use. Cannot be null.
   */
  public void setCreationOptionsRepository(PublicKeyCredentialCreationOptionsRepository creationOptionsRepository) {
    Assert.notNull(creationOptionsRepository, "creationOptionsRepository is required");
    this.repository = creationOptionsRepository;
  }

  /**
   * Set the {@link HttpMessageConverter} to read the
   * {@link WebAuthnRegistrationFilter.WebAuthnRegistrationRequest} and write the
   * response. The default is {@link JacksonJsonHttpMessageConverter}.
   *
   * @param converter the {@link HttpMessageConverter} to use. Cannot be null.
   */
  public void setConverter(HttpMessageConverter<Object> converter) {
    Assert.notNull(converter, "converter is required");
    this.converter = converter;
  }

}
