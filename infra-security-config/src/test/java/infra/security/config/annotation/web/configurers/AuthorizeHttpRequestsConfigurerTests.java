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

package infra.security.config.annotation.web.configurers;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;

import java.util.Set;
import java.util.function.Supplier;

import infra.beans.BeansException;
import infra.beans.factory.BeanCreationException;
import infra.beans.factory.InitializationBeanPostProcessor;
import infra.beans.factory.ObjectProvider;
import infra.beans.factory.annotation.Autowired;
import infra.context.ApplicationEventPublisher;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.context.event.EventListener;
import infra.http.HttpMethod;
import infra.security.access.hierarchicalroles.RoleHierarchy;
import infra.security.access.hierarchicalroles.RoleHierarchyImpl;
import infra.security.authentication.RememberMeAuthenticationToken;
import infra.security.authentication.TestAuthentication;
import infra.security.authorization.AuthenticatedAuthorizationManager;
import infra.security.authorization.AuthorityAuthorizationManager;
import infra.security.authorization.AuthorizationDecision;
import infra.security.authorization.AuthorizationEventPublisher;
import infra.security.authorization.AuthorizationManager;
import infra.security.authorization.AuthorizationManagerFactory;
import infra.security.authorization.AuthorizationObservationContext;
import infra.security.authorization.InfraAuthorizationEventPublisher;
import infra.security.authorization.SingleResultAuthorizationManager;
import infra.security.authorization.event.AuthorizationDeniedEvent;
import infra.security.config.ObjectPostProcessor;
import infra.security.config.annotation.web.AbstractRequestMatcherRegistry;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.config.core.GrantedAuthorityDefaults;
import infra.security.config.observation.SecurityObservationSettings;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.config.web.PathPatternRequestMatcherBuilderFactoryBean;
import infra.security.core.Authentication;
import infra.security.core.authority.AuthorityUtils;
import infra.security.core.authority.SimpleGrantedAuthority;
import infra.security.core.userdetails.User;
import infra.security.core.userdetails.UserDetails;
import infra.security.core.userdetails.UserDetailsService;
import infra.security.provisioning.InMemoryUserDetailsManager;
import infra.security.web.SecurityFilterChain;
import infra.security.web.access.expression.WebExpressionAuthorizationManager;
import infra.security.web.access.intercept.AuthorizationFilter;
import infra.security.web.access.intercept.RequestAuthorizationContext;
import infra.security.web.access.intercept.RequestMatcherDelegatingAuthorizationManager;
import infra.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import infra.stereotype.Component;
import infra.test.web.mock.MockMvc;
import infra.test.web.mock.request.MockHttpRequestBuilder;
import infra.test.web.mock.request.MockRequestCustomizer;
import infra.web.ServerHttpExchange;
import infra.web.annotation.GetMapping;
import infra.web.annotation.PathVariable;
import infra.web.annotation.PostMapping;
import infra.web.annotation.RequestMapping;
import infra.web.annotation.RestController;
import infra.web.config.annotation.EnableWebMvc;
import io.micrometer.observation.Observation;
import io.micrometer.observation.ObservationHandler;
import io.micrometer.observation.ObservationRegistry;
import io.micrometer.observation.ObservationTextPublisher;

import static infra.security.config.Customizer.withDefaults;
import static infra.security.test.web.servlet.request.SecurityMockMvcRequestCustomizers.anonymous;
import static infra.security.test.web.servlet.request.SecurityMockMvcRequestCustomizers.authentication;
import static infra.security.test.web.servlet.request.SecurityMockMvcRequestCustomizers.csrf;
import static infra.security.test.web.servlet.request.SecurityMockMvcRequestCustomizers.user;
import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.request.MockMvcRequestBuilders.post;
import static infra.test.web.mock.result.MockMvcResultMatchers.status;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.any;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.verifyNoMoreInteractions;

/**
 * Tests for {@link AuthorizeHttpRequestsConfigurer}.
 *
 * @author Evgeniy Cheban
 */
@ExtendWith(InfraTestContextExtension.class)
public class AuthorizeHttpRequestsConfigurerTests {

  public final InfraTestContext infra = new InfraTestContext(this);

  @Autowired
  MockMvc mvc;

  @Test
  public void configureWhenAuthorizedHttpRequestsAndNoRequestsThenException() {
    assertThatExceptionOfType(BeanCreationException.class)
            .isThrownBy(() -> this.infra.register(NoRequestsConfig.class).autowire())
            .withMessageContaining(
                    "At least one mapping is required (for example, authorizeHttpRequests().anyRequest().authenticated())");
  }

  @Test
  public void configureNoParameterWhenAuthorizedHttpRequestsAndNoRequestsThenException() {
    assertThatExceptionOfType(BeanCreationException.class)
            .isThrownBy(() -> this.infra.register(NoRequestsNoParameterConfig.class).autowire())
            .withMessageContaining(
                    "At least one mapping is required (for example, authorizeHttpRequests().anyRequest().authenticated())");
  }

  @Test
  public void configureWhenAnyRequestIncompleteMappingThenException() {
    assertThatExceptionOfType(BeanCreationException.class)
            .isThrownBy(() -> this.infra.register(IncompleteMappingConfig.class).autowire())
            .withMessageContaining("An incomplete mapping was found for ");
  }

  @Test
  public void configureNoParameterWhenAnyRequestIncompleteMappingThenException() {
    assertThatExceptionOfType(BeanCreationException.class)
            .isThrownBy(() -> this.infra.register(IncompleteMappingNoParameterConfig.class).autowire())
            .withMessageContaining("An incomplete mapping was found for ");
  }

  @Test
  public void configureWhenMvcMatcherAfterAnyRequestThenException() {
    assertThatExceptionOfType(BeanCreationException.class)
            .isThrownBy(() -> this.infra.register(AfterAnyRequestConfig.class).autowire())
            .withMessageContaining("Can't configure requestMatchers after anyRequest");
  }

  @Test
  public void configureMvcMatcherAccessAuthorizationManagerWhenNotNullThenVerifyUse() throws Exception {
    CustomAuthorizationManagerConfig.authorizationManager = mock(AuthorizationManager.class);
    this.infra.register(CustomAuthorizationManagerConfig.class, BasicController.class).autowire();
    this.mvc.perform(get("/")).andExpect(status().isOk());
    verify(CustomAuthorizationManagerConfig.authorizationManager).authorize(any(), any());
  }

  @Test
  public void configureNoParameterMvcMatcherAccessAuthorizationManagerWhenNotNullThenVerifyUse() throws Exception {
    CustomAuthorizationManagerNoParameterConfig.authorizationManager = mock(AuthorizationManager.class);
    this.infra.register(CustomAuthorizationManagerNoParameterConfig.class, BasicController.class).autowire();
    this.mvc.perform(get("/")).andExpect(status().isOk());
    verify(CustomAuthorizationManagerNoParameterConfig.authorizationManager).authorize(any(), any());
  }

  @Test
  public void configureMvcMatcherAccessAuthorizationManagerWhenNullThenException() {
    CustomAuthorizationManagerConfig.authorizationManager = null;
    assertThatExceptionOfType(BeanCreationException.class)
            .isThrownBy(() -> this.infra.register(CustomAuthorizationManagerConfig.class).autowire())
            .withMessageContaining("manager is required");
  }

  @Test
  public void configureWhenCustomAuthorizationManagerFactoryRegisteredThenUsed() {
    AuthorizationManager<RequestAuthorizationContext> authorizationManager = mock();
    AuthorizationManagerFactory<RequestAuthorizationContext> authorizationManagerFactory = mockAuthorizationManagerFactory(
            authorizationManager);
    AuthorizationManagerFactoryConfig.authorizationManagerFactory = authorizationManagerFactory;
    this.infra.register(AuthorizationManagerFactoryConfig.class).autowire();
    verify(authorizationManagerFactory).permitAll();
    verify(authorizationManagerFactory).denyAll();
    verify(authorizationManagerFactory).hasRole("ADMIN");
    verify(authorizationManagerFactory).hasAllRoles("hasAllRoles1", "hasAllRoles2");
    verify(authorizationManagerFactory).hasAnyRole("USER", "ADMIN");
    verify(authorizationManagerFactory).hasAuthority("write");
    verify(authorizationManagerFactory).hasAnyAuthority("resource.read", "read");
    verify(authorizationManagerFactory).hasAllAuthorities("hasAllAuthorities1", "hasAllAuthorities2");
    verify(authorizationManagerFactory).authenticated();
    verify(authorizationManagerFactory).fullyAuthenticated();
    verify(authorizationManagerFactory).rememberMe();
    verify(authorizationManagerFactory).anonymous();
    verifyNoMoreInteractions(authorizationManagerFactory);
  }

  @Test
  public void configureWhenObjectPostProcessorRegisteredThenInvokedOnAuthorizationManagerAndAuthorizationFilter() {
    this.infra.register(ObjectPostProcessorConfig.class).autowire();
    ObjectPostProcessor<Object> objectPostProcessor = this.infra.getContext()
            .getBean(ObjectPostProcessorConfig.class).objectPostProcessor;
    verify(objectPostProcessor).postProcess(any(RequestMatcherDelegatingAuthorizationManager.class));
    verify(objectPostProcessor).postProcess(any(AuthorizationManager.class));
    verify(objectPostProcessor).postProcess(any(AuthorizationFilter.class));
  }

  @Test
  public void getWhenHasAnyAuthorityRoleUserConfiguredAndAuthorityIsRoleUserThenRespondsWithOk() throws Exception {
    this.infra.register(RoleUserAnyAuthorityConfig.class, BasicController.class).autowire();
    // @formatter:off
		MockHttpRequestBuilder requestWithUser = get("/")
				.with(user("user")
				.authorities(new SimpleGrantedAuthority("ROLE_USER")));
		// @formatter:on
    this.mvc.perform(requestWithUser).andExpect(status().isOk());
  }

  @Test
  public void getWhenHasAnyAuthorityRoleUserConfiguredAndAuthorityIsRoleAdminThenRespondsWithForbidden()
          throws Exception {
    this.infra.register(RoleUserAnyAuthorityConfig.class, BasicController.class).autowire();
    // @formatter:off
		MockHttpRequestBuilder requestWithAdmin = get("/")
				.with(user("user")
				.authorities(new SimpleGrantedAuthority("ROLE_ADMIN")));
		// @formatter:on
    this.mvc.perform(requestWithAdmin).andExpect(status().isForbidden());
  }

  @Test
  public void getWhenHasAnyAuthorityRoleUserConfiguredAndNoAuthorityThenRespondsWithUnauthorized() throws Exception {
    this.infra.register(RoleUserAnyAuthorityConfig.class, BasicController.class).autowire();
    this.mvc.perform(get("/")).andExpect(status().isUnauthorized());
  }

  @Test
  public void getWhenHasAuthorityRoleUserConfiguredAndAuthorityIsRoleUserThenRespondsWithOk() throws Exception {
    this.infra.register(RoleUserAuthorityConfig.class, BasicController.class).autowire();
    // @formatter:off
		MockHttpRequestBuilder requestWithUser = get("/")
				.with(user("user")
				.authorities(new SimpleGrantedAuthority("ROLE_USER")));
		// @formatter:on
    this.mvc.perform(requestWithUser).andExpect(status().isOk());
  }

  @Test
  public void getWhenHasAuthorityRoleUserConfiguredAndAuthorityIsRoleAdminThenRespondsWithForbidden()
          throws Exception {
    this.infra.register(RoleUserAuthorityConfig.class, BasicController.class).autowire();
    // @formatter:off
		MockHttpRequestBuilder requestWithAdmin = get("/")
				.with(user("user")
				.authorities(new SimpleGrantedAuthority("ROLE_ADMIN")));
		// @formatter:on
    this.mvc.perform(requestWithAdmin).andExpect(status().isForbidden());
  }

  @Test
  public void getWhenHasAuthorityRoleUserConfiguredAndNoAuthorityThenRespondsWithUnauthorized() throws Exception {
    this.infra.register(RoleUserAuthorityConfig.class, BasicController.class).autowire();
    this.mvc.perform(get("/")).andExpect(status().isUnauthorized());
  }

  @Test
  public void getWhenAuthorityRoleUserOrAdminRequiredAndAuthorityIsRoleUserThenRespondsWithOk() throws Exception {
    this.infra.register(RoleUserOrRoleAdminAuthorityConfig.class, BasicController.class).autowire();
    // @formatter:off
		MockHttpRequestBuilder requestWithUser = get("/")
				.with(user("user")
				.authorities(new SimpleGrantedAuthority("ROLE_USER")));
		// @formatter:on
    this.mvc.perform(requestWithUser).andExpect(status().isOk());
  }

  @Test
  public void getWhenAuthorityRoleUserOrAdminRequiredAndAuthorityIsRoleAdminThenRespondsWithOk() throws Exception {
    this.infra.register(RoleUserOrRoleAdminAuthorityConfig.class, BasicController.class).autowire();
    // @formatter:off
		MockHttpRequestBuilder requestWithAdmin = get("/")
				.with(user("user")
				.authorities(new SimpleGrantedAuthority("ROLE_ADMIN")));
		// @formatter:on
    this.mvc.perform(requestWithAdmin).andExpect(status().isOk());
  }

  @Test
  public void getWhenAuthorityRoleUserOrAdminRequiredAndAuthorityIsRoleOtherThenRespondsWithForbidden()
          throws Exception {
    this.infra.register(RoleUserOrRoleAdminAuthorityConfig.class, BasicController.class).autowire();
    // @formatter:off
		MockHttpRequestBuilder requestWithOther = get("/")
				.with(user("user")
				.authorities(new SimpleGrantedAuthority("ROLE_OTHER")));
		// @formatter:on
    this.mvc.perform(requestWithOther).andExpect(status().isForbidden());
  }

  @Test
  public void getWhenAuthorityRoleUserOrAdminAuthRequiredAndNoUserThenRespondsWithUnauthorized() throws Exception {
    this.infra.register(RoleUserOrRoleAdminAuthorityConfig.class, BasicController.class).autowire();
    this.mvc.perform(get("/")).andExpect(status().isUnauthorized());
  }

  @Test
  public void getWhenHasRoleUserConfiguredAndRoleIsUserThenRespondsWithOk() throws Exception {
    this.infra.register(RoleUserConfig.class, BasicController.class).autowire();
    // @formatter:off
		MockHttpRequestBuilder requestWithUser = get("/")
				.with(user("user")
				.roles("USER"));
		// @formatter:on
    this.mvc.perform(requestWithUser).andExpect(status().isOk());
  }

  @Test
  public void getWhenHasRoleUserConfiguredAndRoleIsAdminThenRespondsWithForbidden() throws Exception {
    this.infra.register(RoleUserConfig.class, BasicController.class).autowire();
    // @formatter:off
		MockHttpRequestBuilder requestWithAdmin = get("/")
				.with(user("user")
				.roles("ADMIN"));
		// @formatter:on
    this.mvc.perform(requestWithAdmin).andExpect(status().isForbidden());
  }

  @Test
  public void getWhenHasRoleUserAndRoleHierarchyConfiguredThenGreaterRoleTakesPrecedence() throws Exception {
    this.infra.register(RoleHierarchyUserConfig.class, BasicController.class).autowire();
    // @formatter:off
		MockHttpRequestBuilder requestWithAdmin = get("/")
				.with(user("user")
				.roles("ADMIN"));
		// @formatter:on
    this.mvc.perform(requestWithAdmin).andExpect(status().isOk());
  }

  @Test
  public void getWhenRoleUserOrAdminConfiguredAndRoleIsUserThenRespondsWithOk() throws Exception {
    this.infra.register(RoleUserOrAdminConfig.class, BasicController.class).autowire();
    // @formatter:off
		MockHttpRequestBuilder requestWithUser = get("/")
				.with(user("user")
				.roles("USER"));
		// @formatter:on
    this.mvc.perform(requestWithUser).andExpect(status().isOk());
  }

  @Test
  public void getWhenRoleUserOrAdminConfiguredAndRoleIsAdminThenRespondsWithOk() throws Exception {
    this.infra.register(RoleUserOrAdminConfig.class, BasicController.class).autowire();
    // @formatter:off
		MockHttpRequestBuilder requestWithAdmin = get("/")
				.with(user("user")
				.roles("ADMIN"));
		// @formatter:on
    this.mvc.perform(requestWithAdmin).andExpect(status().isOk());
  }

  @Test
  public void getWhenRoleUserOrAdminConfiguredAndRoleIsOtherThenRespondsWithForbidden() throws Exception {
    this.infra.register(RoleUserOrAdminConfig.class, BasicController.class).autowire();
    // @formatter:off
		MockHttpRequestBuilder requestWithRoleOther = get("/")
				.with(user("user")
				.roles("OTHER"));
		// @formatter:on
    this.mvc.perform(requestWithRoleOther).andExpect(status().isForbidden());
  }

  @Test
  public void getWhenDenyAllConfiguredAndNoUserThenRespondsWithUnauthorized() throws Exception {
    this.infra.register(DenyAllConfig.class, BasicController.class).autowire();
    this.mvc.perform(get("/")).andExpect(status().isUnauthorized());
  }

  @Test
  public void getWhenDenyAllConfiguredAndUserLoggedInThenRespondsWithForbidden() throws Exception {
    this.infra.register(DenyAllConfig.class, BasicController.class).autowire();
    // @formatter:off
		MockHttpRequestBuilder requestWithUser = get("/")
				.with(user("user")
				.roles("USER"));
		// @formatter:on
    this.mvc.perform(requestWithUser).andExpect(status().isForbidden());
  }

  @Test
  public void getWhenPermitAllConfiguredAndNoUserThenRespondsWithOk() throws Exception {
    this.infra.register(PermitAllConfig.class, BasicController.class).autowire();
    this.mvc.perform(get("/")).andExpect(status().isOk());
  }

  @Test
  public void getWhenPermitAllConfiguredAndUserLoggedInThenRespondsWithOk() throws Exception {
    this.infra.register(PermitAllConfig.class, BasicController.class).autowire();
    // @formatter:off
		MockHttpRequestBuilder requestWithUser = get("/")
				.with(user("user")
				.roles("USER"));
		// @formatter:on
    this.mvc.perform(requestWithUser).andExpect(status().isOk());
  }

  @Test
  public void authorizeHttpRequestsWhenInvokedTwiceThenUsesOriginalConfiguration() throws Exception {
    this.infra.register(InvokeTwiceDoesNotResetConfig.class, BasicController.class).autowire();
    this.mvc.perform(post("/").with(csrf())).andExpect(status().isUnauthorized());
  }

  @Test
  public void getWhenServletPathRoleAdminConfiguredAndRoleIsUserThenRespondsWithForbidden() throws Exception {
    this.infra.register(ServletPathConfig.class, BasicController.class).autowire();
    MockHttpRequestBuilder requestWithUser = get("/spring/")
            .with(user("user")
                    .roles("USER"));
    this.mvc.perform(requestWithUser).andExpect(status().isForbidden());
  }

  @Test
  public void getWhenServletPathRoleAdminConfiguredAndRoleIsUserAndWithoutServletPathThenRespondsWithForbidden()
          throws Exception {
    this.infra.register(ServletPathConfig.class, BasicController.class).autowire();
    // @formatter:off
		MockHttpRequestBuilder requestWithUser = get("/")
				.with(user("user")
				.roles("USER"));
		// @formatter:on
    this.mvc.perform(requestWithUser).andExpect(status().isForbidden());
  }

  @Test
  public void getWhenServletPathRoleAdminConfiguredAndRoleIsAdminThenRespondsWithOk() throws Exception {
    this.infra.register(ServletPathConfig.class, BasicController.class).autowire();
    // @formatter:off
		MockHttpRequestBuilder requestWithAdmin = get("/spring/")
				.with(user("user")
				.roles("ADMIN"));
		// @formatter:on
    this.mvc.perform(requestWithAdmin).andExpect(status().isOk());
  }

  @Test
  public void requestMatchersWhenBuilderBeanWithBasePathAndRawStringThenHonorsBasePath() throws Exception {
    this.infra.register(RequestMatchersRawStringServletPathConfig.class, BasicController.class).autowire();
    // @formatter:off
		MockHttpRequestBuilder matchedByBasePath = get("/spring/path")
				.with(user("user").roles("USER"));
		// @formatter:on
    this.mvc.perform(matchedByBasePath).andExpect(status().isForbidden());
    this.mvc.perform(get("/path").with(user("user").roles("USER"))).andExpect(status().isOk());
  }

  @Test
  public void getWhenAnyRequestAuthenticatedConfiguredAndNoUserThenRespondsWithUnauthorized() throws Exception {
    this.infra.register(AuthenticatedConfig.class, BasicController.class).autowire();
    this.mvc.perform(get("/")).andExpect(status().isUnauthorized());
  }

  @Test
  public void getWhenCustomAuthorizationEventPublisherThenUses() throws Exception {
    this.infra.register(AuthenticatedConfig.class, AuthorizationEventPublisherConfig.class).autowire();
    this.mvc.perform(get("/")).andExpect(status().isUnauthorized());
    AuthorizationEventPublisher publisher = this.infra.getContext().getBean(AuthorizationEventPublisher.class);
    verify(publisher).publishAuthorizationEvent(any(Supplier.class), any(ServerHttpExchange.class),
            any(AuthorizationDecision.class));
  }

  @Test
  public void getWhenAnyRequestAuthenticatedConfiguredAndUserLoggedInThenRespondsWithOk() throws Exception {
    this.infra.register(AuthenticatedConfig.class, BasicController.class).autowire();
    // @formatter:off
		MockHttpRequestBuilder requestWithUser = get("/")
				.with(user("user")
				.roles("USER"));
		// @formatter:on
    this.mvc.perform(requestWithUser).andExpect(status().isOk());
  }

  @Test
  public void getWhenExpressionHasRoleUserConfiguredAndRoleIsUserThenRespondsWithOk() throws Exception {
    this.infra.register(ExpressionRoleUserConfig.class, BasicController.class).autowire();
    // @formatter:off
		MockHttpRequestBuilder requestWithUser = get("/")
				.with(user("user")
				.roles("USER"));
		// @formatter:on
    this.mvc.perform(requestWithUser).andExpect(status().isOk());
  }

  @Test
  public void getWhenExpressionHasRoleUserConfiguredAndRoleIsAdminThenRespondsWithForbidden() throws Exception {
    this.infra.register(ExpressionRoleUserConfig.class, BasicController.class).autowire();
    // @formatter:off
		MockHttpRequestBuilder requestWithAdmin = get("/")
				.with(user("user")
				.roles("ADMIN"));
		// @formatter:on
    this.mvc.perform(requestWithAdmin).andExpect(status().isForbidden());
  }

  @Test
  public void getWhenExpressionRoleUserOrAdminConfiguredAndRoleIsUserThenRespondsWithOk() throws Exception {
    this.infra.register(ExpressionRoleUserOrAdminConfig.class, BasicController.class).autowire();
    // @formatter:off
		MockHttpRequestBuilder requestWithUser = get("/")
				.with(user("user")
				.roles("USER"));
		// @formatter:on
    this.mvc.perform(requestWithUser).andExpect(status().isOk());
  }

  @Test
  public void getWhenExpressionRoleUserOrAdminConfiguredAndRoleIsAdminThenRespondsWithOk() throws Exception {
    this.infra.register(ExpressionRoleUserOrAdminConfig.class, BasicController.class).autowire();
    // @formatter:off
		MockHttpRequestBuilder requestWithAdmin = get("/")
				.with(user("user")
				.roles("ADMIN"));
		// @formatter:on
    this.mvc.perform(requestWithAdmin).andExpect(status().isOk());
  }

  @Test
  public void getWhenExpressionRoleUserOrAdminConfiguredAndRoleIsOtherThenRespondsWithForbidden() throws Exception {
    this.infra.register(ExpressionRoleUserOrAdminConfig.class, BasicController.class).autowire();
    // @formatter:off
		MockHttpRequestBuilder requestWithRoleOther = get("/")
				.with(user("user")
				.roles("OTHER"));
		// @formatter:on
    this.mvc.perform(requestWithRoleOther).andExpect(status().isForbidden());
  }

  @Test
  public void getWhenCustomRolePrefixAndRoleHasDifferentPrefixThenRespondsWithForbidden() throws Exception {
    this.infra.register(GrantedAuthorityDefaultHasRoleConfig.class, BasicController.class).autowire();
    // @formatter:off
		MockHttpRequestBuilder requestWithUser = get("/")
				.with(user("user")
						.authorities(new SimpleGrantedAuthority("ROLE_USER")));
		// @formatter:on
    this.mvc.perform(requestWithUser).andExpect(status().isForbidden());
  }

  @Test
  public void getWhenCustomRolePrefixAndHasRoleThenRespondsWithOk() throws Exception {
    this.infra.register(GrantedAuthorityDefaultHasRoleConfig.class, BasicController.class).autowire();
    // @formatter:off
		MockHttpRequestBuilder requestWithUser = get("/")
				.with(user("user")
						.authorities(new SimpleGrantedAuthority("CUSTOM_PREFIX_USER")));
		// @formatter:on
    this.mvc.perform(requestWithUser).andExpect(status().isOk());
  }

  @Test
  public void getWhenCustomRolePrefixAndHasAnyRoleThenRespondsWithOk() throws Exception {
    this.infra.register(GrantedAuthorityDefaultHasAnyRoleConfig.class, BasicController.class).autowire();
    // @formatter:off
		MockHttpRequestBuilder requestWithUser = get("/")
				.with(user("user")
						.authorities(new SimpleGrantedAuthority("CUSTOM_PREFIX_USER")));
		MockHttpRequestBuilder requestWithAdmin = get("/")
				.with(user("user")
						.authorities(new SimpleGrantedAuthority("CUSTOM_PREFIX_ADMIN")));
		// @formatter:on
    this.mvc.perform(requestWithUser).andExpect(status().isOk());
    this.mvc.perform(requestWithAdmin).andExpect(status().isOk());
  }

  @Test
  public void getWhenCustomAuthorizationManagerFactoryRegisteredAndPermitAllThenRespondsWithOk() throws Exception {
    AuthorizationManager<RequestAuthorizationContext> authorizationManager = mock();
    AuthorizationManagerFactory<RequestAuthorizationContext> authorizationManagerFactory = mockAuthorizationManagerFactory(
            authorizationManager);
    AuthorizationManager<RequestAuthorizationContext> permitAll = spy(SingleResultAuthorizationManager.permitAll());
    given(authorizationManagerFactory.permitAll()).willReturn(permitAll);
    AuthorizationManagerFactoryConfig.authorizationManagerFactory = authorizationManagerFactory;

    this.infra.register(AuthorizationManagerFactoryConfig.class, AccessTestController.class).autowire();
    MockHttpRequestBuilder request = get("/public").with(anonymous());
    this.mvc.perform(request).andExpect(status().isOk());
    verify(permitAll).authorize(any(), any(RequestAuthorizationContext.class));
    verifyNoMoreInteractions(permitAll);
    verifyNoInteractions(authorizationManager);
  }

  @Test
  public void getWhenCustomAuthorizationManagerFactoryRegisteredAndDenyAllThenRespondsWithForbidden()
          throws Exception {
    AuthorizationManager<RequestAuthorizationContext> authorizationManager = mock();
    AuthorizationManagerFactory<RequestAuthorizationContext> authorizationManagerFactory = mockAuthorizationManagerFactory(
            authorizationManager);
    AuthorizationManager<RequestAuthorizationContext> denyAll = spy(SingleResultAuthorizationManager.denyAll());
    given(authorizationManagerFactory.denyAll()).willReturn(denyAll);
    AuthorizationManagerFactoryConfig.authorizationManagerFactory = authorizationManagerFactory;

    this.infra.register(AuthorizationManagerFactoryConfig.class, AccessTestController.class).autowire();
    MockHttpRequestBuilder request = get("/private").with(user("user"));
    this.mvc.perform(request).andExpect(status().isForbidden());
    verify(denyAll).authorize(any(), any(RequestAuthorizationContext.class));
    verifyNoMoreInteractions(denyAll);
    verifyNoInteractions(authorizationManager);
  }

  @Test
  public void getWhenCustomAuthorizationManagerFactoryRegisteredAndHasRoleThenRespondsWithOk() throws Exception {
    AuthorizationManager<RequestAuthorizationContext> authorizationManager = mock();
    AuthorizationManagerFactory<RequestAuthorizationContext> authorizationManagerFactory = mockAuthorizationManagerFactory(
            authorizationManager);
    AuthorizationManager<RequestAuthorizationContext> hasRole = spy(AuthorityAuthorizationManager.hasRole("ADMIN"));
    given(authorizationManagerFactory.hasRole(anyString())).willReturn(hasRole);
    AuthorizationManagerFactoryConfig.authorizationManagerFactory = authorizationManagerFactory;

    this.infra.register(AuthorizationManagerFactoryConfig.class, AccessTestController.class).autowire();
    MockHttpRequestBuilder request = get("/admin").with(user("admin").roles("ADMIN"));
    this.mvc.perform(request).andExpect(status().isOk());
    verify(hasRole).authorize(any(), any(RequestAuthorizationContext.class));
    verifyNoMoreInteractions(hasRole);
    verifyNoInteractions(authorizationManager);
  }

  @Test
  public void getWhenCustomAuthorizationManagerFactoryRegisteredAndHasAnyRoleThenRespondsWithOk() throws Exception {
    AuthorizationManager<RequestAuthorizationContext> authorizationManager = mock();
    AuthorizationManagerFactory<RequestAuthorizationContext> authorizationManagerFactory = mockAuthorizationManagerFactory(
            authorizationManager);
    AuthorizationManager<RequestAuthorizationContext> hasAnyRole = spy(
            AuthorityAuthorizationManager.hasAnyRole("USER", "ADMIN"));
    given(authorizationManagerFactory.hasAnyRole(any(String[].class))).willReturn(hasAnyRole);
    AuthorizationManagerFactoryConfig.authorizationManagerFactory = authorizationManagerFactory;

    this.infra.register(AuthorizationManagerFactoryConfig.class, AccessTestController.class).autowire();
    MockHttpRequestBuilder request = get("/user").with(user("user").roles("USER"));
    this.mvc.perform(request).andExpect(status().isOk());
    verify(hasAnyRole).authorize(any(), any(RequestAuthorizationContext.class));
    verifyNoMoreInteractions(hasAnyRole);
    verifyNoInteractions(authorizationManager);
  }

  @Test
  public void postWhenCustomAuthorizationManagerFactoryRegisteredAndHasAuthorityThenRespondsWithOk()
          throws Exception {
    AuthorizationManager<RequestAuthorizationContext> authorizationManager = mock();
    AuthorizationManagerFactory<RequestAuthorizationContext> authorizationManagerFactory = mockAuthorizationManagerFactory(
            authorizationManager);
    AuthorizationManager<RequestAuthorizationContext> hasAuthority = spy(
            AuthorityAuthorizationManager.hasAuthority("write"));
    given(authorizationManagerFactory.hasAuthority(anyString())).willReturn(hasAuthority);
    AuthorizationManagerFactoryConfig.authorizationManagerFactory = authorizationManagerFactory;

    this.infra.register(AuthorizationManagerFactoryConfig.class, AccessTestController.class).autowire();
    MockHttpRequestBuilder request = post("/resource")
            .with(user("user").authorities(new SimpleGrantedAuthority("write")))
            .with(csrf());
    this.mvc.perform(request).andExpect(status().isOk());
    verify(hasAuthority).authorize(any(), any(RequestAuthorizationContext.class));
    verifyNoMoreInteractions(hasAuthority);
    verifyNoInteractions(authorizationManager);
  }

  @Test
  public void getWhenCustomAuthorizationManagerFactoryRegisteredAndHasAnyAuthorityThenRespondsWithOk()
          throws Exception {
    AuthorizationManager<RequestAuthorizationContext> authorizationManager = mock();
    AuthorizationManagerFactory<RequestAuthorizationContext> authorizationManagerFactory = mockAuthorizationManagerFactory(
            authorizationManager);
    AuthorizationManager<RequestAuthorizationContext> hasAnyAuthority = spy(
            AuthorityAuthorizationManager.hasAnyAuthority("resource.read", "read"));
    given(authorizationManagerFactory.hasAnyAuthority(any(String[].class))).willReturn(hasAnyAuthority);
    AuthorizationManagerFactoryConfig.authorizationManagerFactory = authorizationManagerFactory;

    this.infra.register(AuthorizationManagerFactoryConfig.class, AccessTestController.class).autowire();
    MockHttpRequestBuilder request = get("/resource")
            .with(user("user").authorities(new SimpleGrantedAuthority("read")));
    this.mvc.perform(request).andExpect(status().isOk());
    verify(hasAnyAuthority).authorize(any(), any(RequestAuthorizationContext.class));
    verifyNoMoreInteractions(hasAnyAuthority);
    verifyNoInteractions(authorizationManager);
  }

  @Test
  public void getWhenCustomAuthorizationManagerFactoryRegisteredAndAuthenticatedThenRespondsWithOk()
          throws Exception {
    AuthorizationManager<RequestAuthorizationContext> authorizationManager = mock();
    AuthorizationManagerFactory<RequestAuthorizationContext> authorizationManagerFactory = mockAuthorizationManagerFactory(
            authorizationManager);
    AuthorizationManager<RequestAuthorizationContext> authenticated = spy(
            AuthenticatedAuthorizationManager.authenticated());
    given(authorizationManagerFactory.authenticated()).willReturn(authenticated);
    AuthorizationManagerFactoryConfig.authorizationManagerFactory = authorizationManagerFactory;

    this.infra.register(AuthorizationManagerFactoryConfig.class, AccessTestController.class).autowire();
    MockHttpRequestBuilder request = get("/authenticated").with(user("user"));
    this.mvc.perform(request).andExpect(status().isOk());
    verify(authenticated).authorize(any(), any(RequestAuthorizationContext.class));
    verifyNoMoreInteractions(authenticated);
    verifyNoInteractions(authorizationManager);
  }

  @Test
  public void getWhenCustomAuthorizationManagerFactoryRegisteredAndFullyAuthenticatedThenRespondsWithOk()
          throws Exception {
    AuthorizationManager<RequestAuthorizationContext> authorizationManager = mock();
    AuthorizationManagerFactory<RequestAuthorizationContext> authorizationManagerFactory = mockAuthorizationManagerFactory(
            authorizationManager);
    AuthorizationManager<RequestAuthorizationContext> fullyAuthenticated = spy(
            AuthenticatedAuthorizationManager.fullyAuthenticated());
    given(authorizationManagerFactory.fullyAuthenticated()).willReturn(fullyAuthenticated);
    AuthorizationManagerFactoryConfig.authorizationManagerFactory = authorizationManagerFactory;

    this.infra.register(AuthorizationManagerFactoryConfig.class, AccessTestController.class).autowire();
    MockHttpRequestBuilder request = get("/fully-authenticated").with(user("user"));
    this.mvc.perform(request).andExpect(status().isOk());
    verify(fullyAuthenticated).authorize(any(), any(RequestAuthorizationContext.class));
    verifyNoMoreInteractions(fullyAuthenticated);
    verifyNoInteractions(authorizationManager);
  }

  @Test
  public void getWhenCustomAuthorizationManagerFactoryRegisteredAndRememberMeThenRespondsWithOk() throws Exception {
    AuthorizationManager<RequestAuthorizationContext> authorizationManager = mock();
    AuthorizationManagerFactory<RequestAuthorizationContext> authorizationManagerFactory = mockAuthorizationManagerFactory(
            authorizationManager);
    AuthorizationManager<RequestAuthorizationContext> rememberMe = spy(
            AuthenticatedAuthorizationManager.rememberMe());
    given(authorizationManagerFactory.rememberMe()).willReturn(rememberMe);
    AuthorizationManagerFactoryConfig.authorizationManagerFactory = authorizationManagerFactory;

    this.infra.register(AuthorizationManagerFactoryConfig.class, AccessTestController.class).autowire();
    MockHttpRequestBuilder request = get("/remember-me")
            .with(authentication(new RememberMeAuthenticationToken("test", "user", Set.of())));
    this.mvc.perform(request).andExpect(status().isOk());
    verify(rememberMe).authorize(any(), any(RequestAuthorizationContext.class));
    verifyNoMoreInteractions(rememberMe);
    verifyNoInteractions(authorizationManager);
  }

  @Test
  public void getWhenCustomAuthorizationManagerFactoryRegisteredAndAnonymousThenRespondsWithOk() throws Exception {
    AuthorizationManager<RequestAuthorizationContext> authorizationManager = mock();
    AuthorizationManagerFactory<RequestAuthorizationContext> authorizationManagerFactory = mockAuthorizationManagerFactory(
            authorizationManager);
    AuthorizationManager<RequestAuthorizationContext> anonymous = spy(
            AuthenticatedAuthorizationManager.anonymous());
    given(authorizationManagerFactory.anonymous()).willReturn(anonymous);
    AuthorizationManagerFactoryConfig.authorizationManagerFactory = authorizationManagerFactory;

    this.infra.register(AuthorizationManagerFactoryConfig.class, AccessTestController.class).autowire();
    MockHttpRequestBuilder request = get("/anonymous").with(anonymous());
    this.mvc.perform(request).andExpect(status().isOk());
    verify(anonymous).authorize(any(), any(RequestAuthorizationContext.class));
    verifyNoMoreInteractions(anonymous);
    verifyNoInteractions(authorizationManager);
  }

  @Test
  public void getWhenCustomAuthorizationManagerFactoryRegisteredAndAccessThenRespondsWithForbidden()
          throws Exception {
    AuthorizationManager<RequestAuthorizationContext> authorizationManager = mock();
    AuthorizationManagerFactoryConfig.authorizationManagerFactory = mockAuthorizationManagerFactory(
            authorizationManager);

    this.infra.register(AuthorizationManagerFactoryConfig.class).autowire();
    MockHttpRequestBuilder request = get("/").with(user("user"));
    this.mvc.perform(request).andExpect(status().isForbidden());
    verifyNoInteractions(authorizationManager);
  }

  @Test
  public void getWhenExpressionHasIpAddressLocalhostConfiguredIpAddressIsLocalhostThenRespondsWithOk()
          throws Exception {
    this.infra.register(ExpressionIpAddressLocalhostConfig.class, BasicController.class).autowire();
    // @formatter:off
		MockHttpRequestBuilder requestFromLocalhost = get("/")
				.with(remoteAddress("127.0.0.1"));
		// @formatter:on
    this.mvc.perform(requestFromLocalhost).andExpect(status().isOk());
  }

  @Test
  public void getWhenExpressionHasIpAddressLocalhostConfiguredIpAddressIsOtherThenRespondsWithForbidden()
          throws Exception {
    this.infra.register(ExpressionIpAddressLocalhostConfig.class, BasicController.class).autowire();
    // @formatter:off
		MockHttpRequestBuilder requestFromOtherHost = get("/")
				.with(remoteAddress("192.168.0.1"));
		// @formatter:on
    this.mvc.perform(requestFromOtherHost).andExpect(status().isForbidden());
  }

  @Test
  public void requestWhenMvcMatcherPathVariablesThenMatchesOnPathVariables() throws Exception {
    this.infra.register(MvcMatcherPathVariablesInLambdaConfig.class).autowire();
    MockHttpRequestBuilder request = get("/user/user");
    this.mvc.perform(request).andExpect(status().isOk());
    request = get("/user/deny");
    this.mvc.perform(request).andExpect(status().isUnauthorized());

    UserDetails user = TestAuthentication.withUsername("taehong").build();
    Authentication authentication = TestAuthentication.authenticated(user);
    request = get("/v2/user/{username}", user.getUsername()).with(authentication(authentication));
    this.mvc.perform(request).andExpect(status().isOk());

    request = get("/v2/user/{username}", "withNoAuthentication");
    this.mvc.perform(request).andExpect(status().isUnauthorized());

    request = get("/v2/user/{username}", "another").with(authentication(authentication));
    this.mvc.perform(request).andExpect(status().isForbidden());
  }

  private static MockRequestCustomizer remoteAddress(String remoteAddress) {
    return (request, context) -> {
      request.setRemoteAddr(remoteAddress);
    };
  }

  private AuthorizationManagerFactory<RequestAuthorizationContext> mockAuthorizationManagerFactory(
          AuthorizationManager<RequestAuthorizationContext> authorizationManager) {
    AuthorizationManagerFactory<RequestAuthorizationContext> authorizationManagerFactory = mock();
    given(authorizationManagerFactory.permitAll()).willReturn(authorizationManager);
    given(authorizationManagerFactory.denyAll()).willReturn(authorizationManager);
    given(authorizationManagerFactory.hasRole(anyString())).willReturn(authorizationManager);
    given(authorizationManagerFactory.hasAnyRole(any(String[].class))).willReturn(authorizationManager);
    given(authorizationManagerFactory.hasAllRoles(any(String[].class))).willReturn(authorizationManager);
    given(authorizationManagerFactory.hasAuthority(anyString())).willReturn(authorizationManager);
    given(authorizationManagerFactory.hasAnyAuthority(any(String[].class))).willReturn(authorizationManager);
    given(authorizationManagerFactory.hasAllAuthorities(any(String[].class))).willReturn(authorizationManager);
    given(authorizationManagerFactory.authenticated()).willReturn(authorizationManager);
    given(authorizationManagerFactory.fullyAuthenticated()).willReturn(authorizationManager);
    given(authorizationManagerFactory.rememberMe()).willReturn(authorizationManager);
    given(authorizationManagerFactory.anonymous()).willReturn(authorizationManager);

    return authorizationManagerFactory;
  }

  @Test
  public void getWhenFullyAuthenticatedConfiguredAndRememberMeTokenThenRespondsWithUnauthorized() throws Exception {
    this.infra.register(FullyAuthenticatedConfig.class, BasicController.class).autowire();
    RememberMeAuthenticationToken rememberMe = new RememberMeAuthenticationToken("key", "user",
            AuthorityUtils.createAuthorityList("ROLE_USER"));
    MockHttpRequestBuilder requestWithRememberMe = get("/").with(authentication(rememberMe));
    this.mvc.perform(requestWithRememberMe).andExpect(status().isUnauthorized());
  }

  @Test
  public void getWhenFullyAuthenticatedConfiguredAndUserThenRespondsWithOk() throws Exception {
    this.infra.register(FullyAuthenticatedConfig.class, BasicController.class).autowire();
    MockHttpRequestBuilder requestWithUser = get("/").with(user("user").roles("USER"));
    this.mvc.perform(requestWithUser).andExpect(status().isOk());
  }

  @Test
  public void getWhenRememberMeConfiguredAndNoUserThenRespondsWithUnauthorized() throws Exception {
    this.infra.register(RememberMeConfig.class, BasicController.class).autowire();
    this.mvc.perform(get("/")).andExpect(status().isUnauthorized());
  }

  @Test
  public void getWhenRememberMeConfiguredAndRememberMeTokenThenRespondsWithOk() throws Exception {
    this.infra.register(RememberMeConfig.class, BasicController.class).autowire();
    RememberMeAuthenticationToken rememberMe = new RememberMeAuthenticationToken("key", "user",
            AuthorityUtils.createAuthorityList("ROLE_USER"));
    MockHttpRequestBuilder requestWithRememberMe = get("/").with(authentication(rememberMe));
    this.mvc.perform(requestWithRememberMe).andExpect(status().isOk());
  }

  @Test
  public void getWhenAnonymousConfiguredAndAnonymousUserThenRespondsWithOk() throws Exception {
    this.infra.register(AnonymousConfig.class, BasicController.class).autowire();
    this.mvc.perform(get("/")).andExpect(status().isOk());
  }

  @Test
  public void getWhenAnonymousConfiguredAndLoggedInUserThenRespondsWithForbidden() throws Exception {
    this.infra.register(AnonymousConfig.class, BasicController.class).autowire();
    MockHttpRequestBuilder requestWithUser = get("/").with(user("user"));
    this.mvc.perform(requestWithUser).andExpect(status().isForbidden());
  }

  @Test
  public void getWhenNotConfigAndAuthenticatedThenRespondsWithForbidden() throws Exception {
    this.infra.register(NotConfig.class, BasicController.class).autowire();
    MockHttpRequestBuilder requestWithUser = get("/").with(user("user"));
    this.mvc.perform(requestWithUser).andExpect(status().isForbidden());
  }

  @Test
  public void getWhenNotConfigAndNotAuthenticatedThenRespondsWithOk() throws Exception {
    this.infra.register(NotConfig.class, BasicController.class).autowire();
    MockHttpRequestBuilder requestWithUser = get("/");
    this.mvc.perform(requestWithUser).andExpect(status().isOk());
  }

  @Test
  public void getWhenObservationRegistryThenObserves() throws Exception {
    this.infra.register(RoleUserConfig.class, BasicController.class, ObservationRegistryConfig.class).autowire();
    ObservationHandler<Observation.Context> handler = this.infra.getContext().getBean(ObservationHandler.class);
    this.mvc.perform(get("/").with(user("user").roles("USER"))).andExpect(status().isOk());
    ArgumentCaptor<Observation.Context> context = ArgumentCaptor.forClass(Observation.Context.class);
    verify(handler, atLeastOnce()).onStart(context.capture());
    assertThat(context.getAllValues()).anyMatch((c) -> c instanceof AuthorizationObservationContext);
    verify(handler, atLeastOnce()).onStop(context.capture());
    assertThat(context.getAllValues()).anyMatch((c) -> c instanceof AuthorizationObservationContext);
    this.mvc.perform(get("/").with(user("user").roles("WRONG"))).andExpect(status().isForbidden());
    verify(handler).onError(any());
  }

  @Test
  public void getWhenExcludeAuthorizationObservationsThenUnobserved() throws Exception {
    this.infra
            .register(RoleUserConfig.class, BasicController.class, ObservationRegistryConfig.class,
                    SelectableObservationsConfig.class)
            .autowire();
    ObservationHandler<Observation.Context> handler = this.infra.getContext().getBean(ObservationHandler.class);
    this.mvc.perform(get("/").with(user("user").roles("USER"))).andExpect(status().isOk());
    this.mvc.perform(get("/").with(user("user").roles("WRONG"))).andExpect(status().isForbidden());
    verifyNoInteractions(handler);
  }

  @Test
  public void getWhenDeniedThenParameterizedAuthorizationDeniedEventIsPublished() throws Exception {
    this.infra.register(DenyAllConfig.class, EventPublisherConfig.class, AuthorizationDeniedListener.class)
            .autowire();
    this.mvc.perform(get("/").with(user("user")));
    assertThat(this.infra.getContext().getBean(AuthorizationDeniedListener.class).invocations).isEqualTo(1);
  }

  @Test
  public void requestMatchersWhenFactoryBeanThenAuthorizes() throws Exception {
    this.infra.register(PathPatternFactoryBeanConfig.class).autowire();
    this.mvc.perform(get("/path/resource")).andExpect(status().isUnauthorized());
    this.mvc.perform(get("/path/resource").with(user("user").roles("USER"))).andExpect(status().isNotFound());
  }

  @Configuration
  @EnableWebSecurity
  static class GrantedAuthorityDefaultHasRoleConfig {

    @Bean
    GrantedAuthorityDefaults grantedAuthorityDefaults() {
      return new GrantedAuthorityDefaults("CUSTOM_PREFIX_");
    }

    @Bean
    SecurityFilterChain myFilterChain(HttpSecurity http) throws Exception {
      return http.authorizeHttpRequests((c) -> c.anyRequest().hasRole("USER")).build();
    }

  }

  @Configuration
  @EnableWebSecurity
  static class GrantedAuthorityDefaultHasAnyRoleConfig {

    @Bean
    GrantedAuthorityDefaults grantedAuthorityDefaults() {
      return new GrantedAuthorityDefaults("CUSTOM_PREFIX_");
    }

    @Bean
    SecurityFilterChain myFilterChain(HttpSecurity http) throws Exception {
      return http.authorizeHttpRequests((c) -> c.anyRequest().hasAnyRole("USER", "ADMIN")).build();
    }

  }

  @Configuration
  @EnableWebSecurity
  static class NoRequestsConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			return http
					.authorizeHttpRequests(withDefaults())
					.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class NoRequestsNoParameterConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests(withDefaults());
			// @formatter:on

      return http.build();
    }

  }

  @Configuration
  @EnableWebSecurity
  static class IncompleteMappingConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			return http
					.authorizeHttpRequests(AbstractRequestMatcherRegistry::anyRequest)
					.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class IncompleteMappingNoParameterConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((authorize) -> authorize
					.anyRequest());
			// @formatter:on

      return http.build();
    }

  }

  @Configuration
  @EnableWebSecurity
  static class AfterAnyRequestConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			return http
					.authorizeHttpRequests((authorize) -> authorize
						.anyRequest().authenticated()
						.requestMatchers("/path").hasRole("USER")
					)
					.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class CustomAuthorizationManagerConfig {

    static AuthorizationManager<RequestAuthorizationContext> authorizationManager;

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			return http
					.authorizeHttpRequests((authorize) -> authorize
						.anyRequest().access(authorizationManager)
					)
					.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class CustomAuthorizationManagerNoParameterConfig {

    static AuthorizationManager<RequestAuthorizationContext> authorizationManager;

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((authorize) -> authorize
					.anyRequest().access(authorizationManager));
			// @formatter:on

      return http.build();
    }

  }

  @Configuration
  @EnableWebSecurity
  static class AuthorizationManagerFactoryConfig {

    static AuthorizationManagerFactory<RequestAuthorizationContext> authorizationManagerFactory;

    @Bean
    AuthorizationManagerFactory<RequestAuthorizationContext> authorizationManagerFactory() {
      return authorizationManagerFactory;
    }

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((authorize) -> authorize
					.requestMatchers("/public").permitAll()
					.requestMatchers("/private").denyAll()
					.requestMatchers("/admin").hasRole("ADMIN")
					.requestMatchers("/user").hasAnyRole("USER", "ADMIN")
					.requestMatchers("/hasAllRoles").hasAllRoles("hasAllRoles1", "hasAllRoles2")
					.requestMatchers(HttpMethod.POST, "/resource").hasAuthority("write")
					.requestMatchers("/resource").hasAnyAuthority("resource.read", "read")
					.requestMatchers("/hasAllAuthorities").hasAllAuthorities("hasAllAuthorities1", "hasAllAuthorities2")
					.requestMatchers("/authenticated").authenticated()
					.requestMatchers("/fully-authenticated").fullyAuthenticated()
					.requestMatchers("/remember-me").rememberMe()
					.requestMatchers("/anonymous").anonymous()
					.anyRequest().access((authentication, context) -> new AuthorizationDecision(false))
				);
			// @formatter:on

      return http.build();
    }

  }

  @Configuration
  @EnableWebSecurity
  static class ObjectPostProcessorConfig {

    ObjectPostProcessor<Object> objectPostProcessor = spy(ReflectingObjectPostProcessor.class);

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			return http
					.authorizeHttpRequests((authorize) -> authorize
						.anyRequest().authenticated()
					)
					.build();
			// @formatter:on
    }

    @Bean
    ObjectPostProcessor<Object> objectPostProcessor() {
      return this.objectPostProcessor;
    }

  }

  static class ReflectingObjectPostProcessor implements ObjectPostProcessor<Object> {

    @Override
    public <O> O postProcess(O object) {
      return object;
    }

  }

  @Configuration
  @EnableWebSecurity
  static class RoleUserAnyAuthorityConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			return http
				.httpBasic(withDefaults())
				.authorizeHttpRequests((authorize) -> authorize
						.anyRequest().hasAnyAuthority("ROLE_USER")
				)
				.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class RoleUserAuthorityConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			return http
				.httpBasic(withDefaults())
				.authorizeHttpRequests((authorize) -> authorize
						.anyRequest().hasAuthority("ROLE_USER")
				)
				.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class RoleUserOrRoleAdminAuthorityConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			return http
				.httpBasic(withDefaults())
				.authorizeHttpRequests((authorize) -> authorize
						.anyRequest().hasAnyAuthority("ROLE_USER", "ROLE_ADMIN")
				)
				.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class RoleUserConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			return http
					.authorizeHttpRequests((authorize) -> authorize
						.anyRequest().hasRole("USER")
					)
					.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class RoleHierarchyUserConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			return http
					.authorizeHttpRequests((authorize) -> authorize
						.anyRequest().hasRole("USER")
					)
					.build();
			// @formatter:on
    }

    @Bean
    RoleHierarchy roleHierarchy() {
      return RoleHierarchyImpl.fromHierarchy("ROLE_ADMIN > ROLE_USER");
    }

  }

  @Configuration
  @EnableWebSecurity
  static class RoleUserOrAdminConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			return http
					.authorizeHttpRequests((authorize) -> authorize
						.anyRequest().hasAnyRole("USER", "ADMIN")
					)
					.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class DenyAllConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			return http
				.httpBasic(withDefaults())
				.authorizeHttpRequests((authorize) -> authorize
						.anyRequest().denyAll()
				)
				.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class PermitAllConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			return http
					.authorizeHttpRequests((authorize) -> authorize
						.anyRequest().permitAll()
					)
					.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class InvokeTwiceDoesNotResetConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			return http
				.httpBasic(withDefaults())
				.authorizeHttpRequests((authorize) -> authorize
						.anyRequest().authenticated()
				)
				.authorizeHttpRequests(withDefaults())
				.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebMvc
  @EnableWebSecurity
  static class ServletPathConfig {

    @Bean
    PathPatternRequestMatcherBuilderFactoryBean requestMatcherBuilder() {
      PathPatternRequestMatcherBuilderFactoryBean bean = new PathPatternRequestMatcherBuilderFactoryBean();
      bean.setBasePath("/spring");
      return bean;
    }

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http, PathPatternRequestMatcher.Builder builder) throws Exception {
      // @formatter:off
			return http
					.authorizeHttpRequests((authorize) -> authorize
						.requestMatchers(builder.matcher("/")).hasRole("ADMIN")
					)
					.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebMvc
  @EnableWebSecurity
  static class RequestMatchersRawStringServletPathConfig {

    @Bean
    PathPatternRequestMatcherBuilderFactoryBean requestMatcherBuilder() {
      PathPatternRequestMatcherBuilderFactoryBean bean = new PathPatternRequestMatcherBuilderFactoryBean();
      bean.setBasePath("/spring");
      return bean;
    }

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			return http
					.authorizeHttpRequests((authorize) -> authorize
						.requestMatchers("/path").hasRole("ADMIN")
						.anyRequest().permitAll()
					)
					.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class AuthenticatedConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			return http
				.httpBasic(withDefaults())
				.authorizeHttpRequests((authorize) -> authorize
						.anyRequest().authenticated()
				)
				.build();
			// @formatter:on
    }

    @Bean
    UserDetailsService users() {
      return new InMemoryUserDetailsManager(
              User.withUsername("user").password("{noop}password").roles("USER").build());
    }

  }

  @Configuration
  @EnableWebSecurity
  static class ExpressionRoleUserConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			return http
					.authorizeHttpRequests((authorize) -> authorize
						.anyRequest().access(new WebExpressionAuthorizationManager("hasRole('USER')"))
					)
					.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class ExpressionRoleUserOrAdminConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			return http
					.authorizeHttpRequests((authorize) -> authorize
						.anyRequest().access(new WebExpressionAuthorizationManager("hasRole('USER') or hasRole('ADMIN')"))
					)
					.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class ExpressionIpAddressLocalhostConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			return http
					.authorizeHttpRequests((authorize) -> authorize
						.anyRequest().access(new WebExpressionAuthorizationManager("hasIpAddress('127.0.0.1')"))
					)
					.build();
			// @formatter:on
    }

  }

  @EnableWebSecurity
  @Configuration
  @EnableWebMvc
  static class MvcMatcherPathVariablesInLambdaConfig {

    @Bean
    SecurityFilterChain chain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.httpBasic(withDefaults())
				.authorizeHttpRequests((authorize) -> authorize
					.requestMatchers("/user/{username}").access(new WebExpressionAuthorizationManager("#username == 'user'"))
					.requestMatchers("/v2/user/{username}").hasVariable("username").equalTo(Authentication::getName)
				);
			// @formatter:on
      return http.build();
    }

    @RestController
    static class PathController {

      @RequestMapping("/user/{username}")
      String path(@PathVariable("username") String username) {
        return username;
      }

      @RequestMapping("/v2/user/{username}")
      String pathV2(@PathVariable("username") String username) {
        return username;
      }

    }

  }

  @Configuration
  @EnableWebSecurity
  static class FullyAuthenticatedConfig {

    @Bean
    SecurityFilterChain chain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.httpBasic(withDefaults())
				.rememberMe(withDefaults())
				.authorizeHttpRequests((authorize) -> authorize
					.anyRequest().fullyAuthenticated()
				);
			// @formatter:on
      return http.build();
    }

    @Bean
    UserDetailsService userDetailsService() {
      return new InMemoryUserDetailsManager(TestAuthentication.user());
    }

  }

  @Configuration
  @EnableWebSecurity
  static class RememberMeConfig {

    @Bean
    SecurityFilterChain chain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.httpBasic(withDefaults())
				.rememberMe(withDefaults())
				.authorizeHttpRequests((authorize) -> authorize
					.anyRequest().rememberMe()
				);
			// @formatter:on
      return http.build();
    }

    @Bean
    UserDetailsService userDetailsService() {
      return new InMemoryUserDetailsManager(TestAuthentication.user());
    }

  }

  @Configuration
  @EnableWebSecurity
  static class AnonymousConfig {

    @Bean
    SecurityFilterChain chain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.httpBasic(withDefaults())
				.authorizeHttpRequests((authorize) -> authorize
					.anyRequest().anonymous()
				);
			// @formatter:on
      return http.build();
    }

  }

  @Configuration
  @EnableWebSecurity
  static class NotConfig {

    @Bean
    SecurityFilterChain chain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.httpBasic(withDefaults())
				.authorizeHttpRequests((authorize) -> authorize
					.anyRequest().not().authenticated()
				);
			// @formatter:on
      return http.build();
    }

  }

  @Configuration
  static class AuthorizationEventPublisherConfig {

    private final AuthorizationEventPublisher publisher = mock(AuthorizationEventPublisher.class);

    @Bean
    AuthorizationEventPublisher authorizationEventPublisher() {
      return this.publisher;
    }

  }

  @RestController
  static class BasicController {

    @GetMapping("/")
    void rootGet() {
    }

    @PostMapping("/")
    void rootPost() {
    }

    @GetMapping("/path")
    void path() {
    }

  }

  @RestController
  static class AccessTestController {

    @RequestMapping("/public")
    void publicEndpoint() {
    }

    @RequestMapping("/private")
    void privateEndpoint() {
    }

    @RequestMapping("/admin")
    void adminEndpoint() {
    }

    @RequestMapping("/user")
    void userEndpoint() {
    }

    @RequestMapping("/resource")
    void resourceEndpoint() {
    }

    @RequestMapping("/authenticated")
    void authenticatedEndpoint() {
    }

    @RequestMapping("/fully-authenticated")
    void fullyAuthenticatedEndpoint() {
    }

    @RequestMapping("/remember-me")
    void rememberMeEndpoint() {
    }

    @RequestMapping("/anonymous")
    void anonymousEndpoint() {
    }

  }

  @Configuration
  static class ObservationRegistryConfig {

    private final ObservationRegistry registry = ObservationRegistry.create();

    private final ObservationHandler<Observation.Context> handler = spy(new ObservationTextPublisher());

    @Bean
    ObservationRegistry observationRegistry() {
      return this.registry;
    }

    @Bean
    ObservationHandler<Observation.Context> observationHandler() {
      return this.handler;
    }

    @Bean
    ObservationRegistryPostProcessor observationRegistryPostProcessor(
            ObjectProvider<ObservationHandler<Observation.Context>> handler) {
      return new ObservationRegistryPostProcessor(handler);
    }

  }

  static class ObservationRegistryPostProcessor implements InitializationBeanPostProcessor {

    private final ObjectProvider<ObservationHandler<Observation.Context>> handler;

    ObservationRegistryPostProcessor(ObjectProvider<ObservationHandler<Observation.Context>> handler) {
      this.handler = handler;
    }

    @Override
    public Object postProcessAfterInitialization(Object bean, String beanName) throws BeansException {
      if (bean instanceof ObservationRegistry registry) {
        registry.observationConfig().observationHandler(this.handler.get());
      }
      return bean;
    }

  }

  @Configuration
  static class SelectableObservationsConfig {

    @Bean
    SecurityObservationSettings observabilityDefaults() {
      return SecurityObservationSettings.withDefaults().shouldObserveAuthorizations(false).build();
    }

  }

  @Configuration
  @EnableWebSecurity
  @EnableWebMvc
  static class PathPatternRequestMatcherBuilderConfig {

    @Bean
    SecurityFilterChain security(HttpSecurity http) throws Exception {
      PathPatternRequestMatcher.Builder mvc = PathPatternRequestMatcher.withDefaults().basePath("/mvc");
      // @formatter:off
			http
				.authorizeHttpRequests((authorize) -> authorize
					.requestMatchers(mvc.matcher("/path/**")).hasRole("USER")
				)
				.httpBasic(withDefaults());
			// @formatter:on

      return http.build();
    }

  }

  @Configuration
  @EnableWebSecurity
  @EnableWebMvc
  static class PathPatternFactoryBeanConfig {

    @Bean
    SecurityFilterChain security(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((authorize) -> authorize
					.requestMatchers("/path/**").hasRole("USER")
				)
				.httpBasic(withDefaults());
			// @formatter:on

      return http.build();
    }

  }

  @Configuration
  static class EventPublisherConfig {

    @Bean
    static AuthorizationEventPublisher eventPublisher(ApplicationEventPublisher publisher) {
      return new InfraAuthorizationEventPublisher(publisher);
    }

  }

  @Component
  static class AuthorizationDeniedListener {

    int invocations;

    @EventListener
    void onRequestDenied(AuthorizationDeniedEvent<? extends ServerHttpExchange> denied) {
      this.invocations++;
    }

  }

}
