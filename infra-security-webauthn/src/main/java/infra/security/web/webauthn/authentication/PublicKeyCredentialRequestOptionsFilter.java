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

package infra.security.web.webauthn.authentication;

import infra.http.HttpHeaders;
import infra.http.HttpMethod;
import infra.http.MediaType;
import infra.http.converter.HttpMessageConverter;
import infra.http.converter.json.JacksonJsonHttpMessageConverter;
import infra.util.Assert;
import infra.security.core.context.SecurityContext;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.context.SecurityContextHolderStrategy;
import infra.security.web.util.matcher.PathPatternRequestMatcher;
import infra.security.web.util.matcher.RequestMatcher;
import infra.security.web.webauthn.api.PublicKeyCredentialRequestOptions;
import infra.security.web.webauthn.jackson.WebauthnJacksonModule;
import infra.security.web.webauthn.management.ImmutablePublicKeyCredentialRequestOptionsRequest;
import infra.security.web.webauthn.management.WebAuthnRelyingPartyOperations;
import infra.web.Filter;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;
import tools.jackson.databind.json.JsonMapper;

/**
 * A {@link infra.web.Filter} that renders the
 * {@link PublicKeyCredentialRequestOptions} in order to <a href=
 * "https://w3c.github.io/webappsec-credential-management/#dom-credentialscontainer-get">get</a>
 * a credential.
 *
 * @author Rob Winch
 */
public class PublicKeyCredentialRequestOptionsFilter implements Filter {

  private RequestMatcher matcher = PathPatternRequestMatcher.withDefaults()
          .matcher(HttpMethod.POST, "/webauthn/authenticate/options").withinApplication();

  private SecurityContextHolderStrategy securityContextHolderStrategy = SecurityContextHolder
          .getContextHolderStrategy();

  private final WebAuthnRelyingPartyOperations rpOptions;

  private PublicKeyCredentialRequestOptionsRepository requestOptionsRepository = new HttpSessionPublicKeyCredentialRequestOptionsRepository();

  private HttpMessageConverter<Object> converter = new JacksonJsonHttpMessageConverter(
          JsonMapper.builder().addModule(new WebauthnJacksonModule()).build());

  /**
   * Creates a new instance with the provided {@link WebAuthnRelyingPartyOperations}.
   *
   * @param rpOptions the {@link WebAuthnRelyingPartyOperations} to use. Cannot be null.
   */
  public PublicKeyCredentialRequestOptionsFilter(WebAuthnRelyingPartyOperations rpOptions) {
    Assert.notNull(rpOptions, "rpOperations is required");
    this.rpOptions = rpOptions;
  }

  /**
   * Sets the {@link RequestMatcher} used to trigger this filter. By default, the
   * {@link RequestMatcher} is {@code POST /webauthn/authenticate/options}.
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

    SecurityContext context = this.securityContextHolderStrategy.getContext();
    ImmutablePublicKeyCredentialRequestOptionsRequest optionsRequest = new ImmutablePublicKeyCredentialRequestOptionsRequest(
            context.getAuthentication());
    PublicKeyCredentialRequestOptions credentialRequestOptions = this.rpOptions
            .createCredentialRequestOptions(optionsRequest);
    this.requestOptionsRepository.save(request, credentialRequestOptions);
    request.setHeader(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_JSON_VALUE);
    this.converter.write(credentialRequestOptions, MediaType.APPLICATION_JSON, request.asHttpOutputMessage());

  }

  /**
   * Sets the {@link PublicKeyCredentialRequestOptionsRepository} to use.
   *
   * @param requestOptionsRepository the
   * {@link PublicKeyCredentialRequestOptionsRepository} to use. Cannot be null.
   */
  public void setRequestOptionsRepository(PublicKeyCredentialRequestOptionsRepository requestOptionsRepository) {
    Assert.notNull(requestOptionsRepository, "requestOptionsRepository is required");
    this.requestOptionsRepository = requestOptionsRepository;
  }

  /**
   * Sets the {@link HttpMessageConverter} to use.
   *
   * @param converter the {@link HttpMessageConverter} to use. Cannot be null.
   */
  public void setConverter(HttpMessageConverter<Object> converter) {
    Assert.notNull(converter, "converter is required");
    this.converter = converter;
  }

  /**
   * Sets the {@link SecurityContextHolderStrategy} to use.
   *
   * @param securityContextHolderStrategy the {@link SecurityContextHolderStrategy} to
   * use. Cannot be null.
   */
  public void setSecurityContextHolderStrategy(SecurityContextHolderStrategy securityContextHolderStrategy) {
    Assert.notNull(securityContextHolderStrategy, "securityContextHolderStrategy is required");
    this.securityContextHolderStrategy = securityContextHolderStrategy;
  }

}
