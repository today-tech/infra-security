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

package infra.security.config.annotation.web;

import infra.security.authentication.AuthenticationProvider;
import infra.security.config.annotation.SecurityBuilder;
import infra.security.config.annotation.SecurityConfigurer;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.core.userdetails.UserDetailsService;
import infra.security.oauth2.server.resource.web.authentication.BearerTokenAuthenticationFilter;
import infra.security.saml2.provider.service.web.Saml2WebSsoAuthenticationRequestFilter;
import infra.security.saml2.provider.service.web.authentication.Saml2WebSsoAuthenticationFilter;
import infra.security.web.DefaultSecurityFilterChain;
import infra.security.web.access.ExceptionTranslationFilter;
import infra.security.web.access.intercept.AuthorizationFilter;
import infra.security.web.authentication.AnonymousAuthenticationFilter;
import infra.security.web.authentication.AuthenticationFilter;
import infra.security.web.authentication.UsernamePasswordAuthenticationFilter;
import infra.security.web.authentication.logout.LogoutFilter;
import infra.security.web.authentication.preauth.AbstractPreAuthenticatedProcessingFilter;
import infra.security.web.authentication.preauth.x509.X509AuthenticationFilter;
import infra.security.web.authentication.rememberme.RememberMeAuthenticationFilter;
import infra.security.web.authentication.switchuser.SwitchUserFilter;
import infra.security.web.authentication.ui.DefaultLoginPageGeneratingFilter;
import infra.security.web.authentication.ui.DefaultLogoutPageGeneratingFilter;
import infra.security.web.authentication.www.BasicAuthenticationFilter;
import infra.security.web.authentication.www.DigestAuthenticationFilter;
import infra.security.web.context.SecurityContextHolderFilter;
import infra.security.web.context.request.async.WebAsyncManagerIntegrationFilter;
import infra.security.web.csrf.CsrfFilter;
import infra.security.web.header.HeaderWriterFilter;
import infra.security.web.jaasapi.JaasApiIntegrationFilter;
import infra.security.web.savedrequest.RequestCacheAwareFilter;
import infra.security.web.session.ConcurrentSessionFilter;
import infra.security.web.session.ForceEagerSessionCreationFilter;
import infra.security.web.session.SessionManagementFilter;
import infra.security.web.transport.HttpsRedirectFilter;
import infra.web.Filter;
import infra.web.filter.CorsFilter;

/**
 * @param <H> the concrete builder type
 * @author Rob Winch
 */
public interface HttpSecurityBuilder<H extends HttpSecurityBuilder<H>> extends SecurityBuilder<DefaultSecurityFilterChain> {

  /**
   * Gets the {@link SecurityConfigurer} by its class name or <code>null</code> if not
   * found. Note that object hierarchies are not considered.
   *
   * @param clazz the Class of the {@link SecurityConfigurer} to attempt to get.
   */
  <C extends SecurityConfigurer<DefaultSecurityFilterChain, H>> C getConfigurer(Class<C> clazz);

  /**
   * Removes the {@link SecurityConfigurer} by its class name or <code>null</code> if
   * not found. Note that object hierarchies are not considered.
   *
   * @param clazz the Class of the {@link SecurityConfigurer} to attempt to remove.
   * @return the {@link SecurityConfigurer} that was removed or null if not found
   */
  <C extends SecurityConfigurer<DefaultSecurityFilterChain, H>> C removeConfigurer(Class<C> clazz);

  /**
   * Sets an object that is shared by multiple {@link SecurityConfigurer}.
   *
   * @param sharedType the Class to key the shared object by.
   * @param object the Object to store
   */
  <C> void setSharedObject(Class<C> sharedType, C object);

  /**
   * Gets a shared Object. Note that object hierarchies are not considered.
   *
   * @param sharedType the type of the shared Object
   * @return the shared Object or null if it is not found
   */
  <C> C getSharedObject(Class<C> sharedType);

  /**
   * Allows adding an additional {@link AuthenticationProvider} to be used
   *
   * @param authenticationProvider the {@link AuthenticationProvider} to be added
   * @return the {@link HttpSecurity} for further customizations
   */
  H authenticationProvider(AuthenticationProvider authenticationProvider);

  /**
   * Allows adding an additional {@link UserDetailsService} to be used
   *
   * @param userDetailsService the {@link UserDetailsService} to be added
   * @return the {@link HttpSecurity} for further customizations
   */
  H userDetailsService(UserDetailsService userDetailsService) throws Exception;

  /**
   * Allows adding a {@link Filter} after one of the known {@link Filter} classes. The
   * known {@link Filter} instances are either a {@link Filter} listed in
   * {@link #addFilter(Filter)} or a {@link Filter} that has already been added using
   * {@link #addFilterAfter(Filter, Class)} or {@link #addFilterBefore(Filter, Class)}.
   *
   * @param filter the {@link Filter} to register after the type {@code afterFilter}
   * @param afterFilter the Class of the known {@link Filter}.
   * @return the {@link HttpSecurity} for further customizations
   */
  H addFilterAfter(Filter filter, Class<? extends Filter> afterFilter);

  /**
   * Allows adding a {@link Filter} before one of the known {@link Filter} classes. The
   * known {@link Filter} instances are either a {@link Filter} listed in
   * {@link #addFilter(Filter)} or a {@link Filter} that has already been added using
   * {@link #addFilterAfter(Filter, Class)} or {@link #addFilterBefore(Filter, Class)}.
   *
   * @param filter the {@link Filter} to register before the type {@code beforeFilter}
   * @param beforeFilter the Class of the known {@link Filter}.
   * @return the {@link HttpSecurity} for further customizations
   */
  H addFilterBefore(Filter filter, Class<? extends Filter> beforeFilter);

  /**
   * Adds a {@link Filter} that must be an instance of or extend one of the Filters
   * provided within the Security framework. The method ensures that the ordering of the
   * Filters is automatically taken care of.
   * <p>
   * The ordering of the Filters is:
   *
   * <ul>
   * <li>{@link ForceEagerSessionCreationFilter}</li>
   * <li>{@link HttpsRedirectFilter}</li>
   * <li>{@link WebAsyncManagerIntegrationFilter}</li>
   * <li>{@link SecurityContextHolderFilter}</li>
   * <li>{@link HeaderWriterFilter}</li>
   * <li>{@link CorsFilter}</li>
   * <li>{@link CsrfFilter}</li>
   * <li>{@link LogoutFilter}</li>
   * <li>{@link infra.security.oauth2.client.web.OAuth2AuthorizationRequestRedirectFilter}</li>
   * <li>{@link Saml2WebSsoAuthenticationRequestFilter}</li>
   * <li>{@link X509AuthenticationFilter}</li>
   * <li>{@link AbstractPreAuthenticatedProcessingFilter}</li>
   * <li>{@code CasAuthenticationFilter} (from {@code infra-security-cas})</li>
   * <li>{@link infra.security.oauth2.client.web.OAuth2LoginAuthenticationFilter}</li>
   * <li>{@link Saml2WebSsoAuthenticationFilter}</li>
   * <li>{@link UsernamePasswordAuthenticationFilter}</li>
   * <li>{@link DefaultLoginPageGeneratingFilter}</li>
   * <li>{@link DefaultLogoutPageGeneratingFilter}</li>
   * <li>{@link ConcurrentSessionFilter}</li>
   * <li>{@link DigestAuthenticationFilter}</li>
   * <li>{@link BearerTokenAuthenticationFilter}</li>
   * <li>{@link BasicAuthenticationFilter}</li>
   * <li>{@link AuthenticationFilter}</li>
   * <li>{@link RequestCacheAwareFilter}</li>
   * <li>{@link JaasApiIntegrationFilter}</li>
   * <li>{@link RememberMeAuthenticationFilter}</li>
   * <li>{@link AnonymousAuthenticationFilter}</li>
   * <li>{@link infra.security.oauth2.client.web.OAuth2AuthorizationCodeGrantFilter}</li>
   * <li>{@link SessionManagementFilter}</li>
   * <li>{@link ExceptionTranslationFilter}</li>
   * <li>{@link AuthorizationFilter}</li>
   * <li>{@link SwitchUserFilter}</li>
   * </ul>
   *
   * @param filter the {@link Filter} to add
   * @return the {@link HttpSecurity} for further customizations
   */
  H addFilter(Filter filter);

}
