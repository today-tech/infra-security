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

package infra.security.web.authentication.switchuser;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import infra.security.authentication.AccountExpiredException;
import infra.security.authentication.CredentialsExpiredException;
import infra.security.authentication.DisabledException;
import infra.security.authentication.UsernamePasswordAuthenticationToken;
import infra.security.core.Authentication;
import infra.security.core.AuthenticationException;
import infra.security.core.GrantedAuthority;
import infra.security.core.authority.AuthorityUtils;
import infra.security.core.authority.SimpleGrantedAuthority;
import infra.security.core.context.SecurityContext;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.context.SecurityContextHolderStrategy;
import infra.security.core.context.SecurityContextImpl;
import infra.security.core.userdetails.User;
import infra.security.core.userdetails.UserDetails;
import infra.security.core.userdetails.UserDetailsService;
import infra.security.core.userdetails.UsernameNotFoundException;
import infra.security.util.FieldUtils;
import infra.security.web.DefaultRedirectStrategy;
import infra.security.web.authentication.SimpleUrlAuthenticationSuccessHandler;
import infra.security.web.context.HttpSessionSecurityContextRepository;
import infra.security.web.context.SecurityContextRepository;
import infra.security.web.util.matcher.AnyRequestMatcher;
import infra.test.util.ReflectionTestUtils;
import infra.web.FilterChain;
import infra.web.mock.MockFilterChain;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;

/**
 * Tests
 * {@link SwitchUserFilter}.
 *
 * @author Mark St.Godard
 * @author Luke Taylor
 */
public class SwitchUserFilterTests {

  private static final List<GrantedAuthority> ROLES_12 = AuthorityUtils.createAuthorityList("ROLE_ONE", "ROLE_TWO");

  @BeforeEach
  public void authenticateCurrentUser() {
    UsernamePasswordAuthenticationToken auth = UsernamePasswordAuthenticationToken.unauthenticated("dano",
            "hawaii50");
    SecurityContextHolder.getContext().setAuthentication(auth);
  }

  @AfterEach
  public void clearContext() {
    SecurityContextHolder.clearContext();
  }

  private MockRequest createMockSwitchRequest() {
    MockRequest request = new MockRequest();
    request.setScheme("http");
    request.setServerName("localhost");
    request.setRequestURI("/login/impersonate");
    request.setMethod("POST");
    return request;
  }

  private Authentication switchToUser(String name) {
    MockRequest request = new MockRequest();
    request.addParameter("myUsernameParameter", name);
    SwitchUserFilter filter = new SwitchUserFilter();
    filter.setUsernameParameter("myUsernameParameter");
    filter.setUserDetailsService(new MockUserDetailsService());
    return filter.attemptSwitchUser(new MockServerHttpExchange(request));
  }

  private Authentication switchToUserWithAuthorityRole(String name, String switchAuthorityRole) {
    MockRequest request = new MockRequest();
    request.addParameter(SwitchUserFilter.INFRA_SECURITY_SWITCH_USERNAME_KEY, name);
    SwitchUserFilter filter = new SwitchUserFilter();
    filter.setUserDetailsService(new MockUserDetailsService());
    filter.setSwitchAuthorityRole(switchAuthorityRole);
    return filter.attemptSwitchUser(new MockServerHttpExchange(request));
  }

  @Test
  public void requiresExitUserMatchesCorrectly() {
    SwitchUserFilter filter = new SwitchUserFilter();
    filter.setExitUserUrl("/j_infra_security_my_exit_user");
    MockRequest request = new MockRequest("POST", "/j_infra_security_my_exit_user");
    assertThat(filter.requiresExitUser(new MockServerHttpExchange(request))).isTrue();
  }

  @Test
  // gh-4249
  public void requiresExitUserWhenEndsWithThenDoesNotMatch() {
    SwitchUserFilter filter = new SwitchUserFilter();
    filter.setExitUserUrl("/j_infra_security_my_exit_user");
    MockRequest request = new MockRequest();
    request.setRequestURI("/foo/bar/j_infra_security_my_exit_user");
    assertThat(filter.requiresExitUser(new MockServerHttpExchange(request))).isFalse();
  }

  @Test
  // gh-4183
  public void requiresExitUserWhenGetThenDoesNotMatch() {
    SwitchUserFilter filter = new SwitchUserFilter();
    MockRequest request = new MockRequest();
    request.setScheme("http");
    request.setServerName("localhost");
    request.setRequestURI("/login/impersonate");
    request.setMethod("GET");
    assertThat(filter.requiresExitUser(new MockServerHttpExchange(request))).isFalse();
  }

  @Test
  public void requiresExitUserWhenMatcherThenWorks() {
    SwitchUserFilter filter = new SwitchUserFilter();
    filter.setExitUserMatcher(AnyRequestMatcher.INSTANCE);
    MockRequest request = new MockRequest();
    request.setRequestURI("/foo/bar/j_infra_security_my_exit_user");
    assertThat(filter.requiresExitUser(new MockServerHttpExchange(request))).isTrue();
  }

  @Test
  public void requiresSwitchMatchesCorrectly() {
    SwitchUserFilter filter = new SwitchUserFilter();
    filter.setSwitchUserUrl("/j_infra_security_my_switch_user");
    MockRequest request = new MockRequest("POST", "/j_infra_security_my_switch_user");
    assertThat(filter.requiresSwitchUser(new MockServerHttpExchange(request))).isTrue();
  }

  @Test
  // gh-4249
  public void requiresSwitchUserWhenEndsWithThenDoesNotMatch() {
    SwitchUserFilter filter = new SwitchUserFilter();
    filter.setSwitchUserUrl("/j_infra_security_my_exit_user");
    MockRequest request = new MockRequest();
    request.setRequestURI("/foo/bar/j_infra_security_my_exit_user");
    assertThat(filter.requiresSwitchUser(new MockServerHttpExchange(request))).isFalse();
  }

  @Test
  // gh-4183
  public void requiresSwitchUserWhenGetThenDoesNotMatch() {
    SwitchUserFilter filter = new SwitchUserFilter();
    MockRequest request = new MockRequest();
    request.setScheme("http");
    request.setServerName("localhost");
    request.setRequestURI("/login/impersonate");
    request.setMethod("GET");
    assertThat(filter.requiresSwitchUser(new MockServerHttpExchange(request))).isFalse();
  }

  @Test
  public void requiresSwitchUserWhenMatcherThenWorks() {
    SwitchUserFilter filter = new SwitchUserFilter();
    filter.setSwitchUserMatcher(AnyRequestMatcher.INSTANCE);
    MockRequest request = new MockRequest();
    request.setRequestURI("/foo/bar/j_infra_security_my_exit_user");
    assertThat(filter.requiresSwitchUser(new MockServerHttpExchange(request))).isTrue();
  }

  @Test
  public void attemptSwitchToUnknownUserFails() {
    MockRequest request = new MockRequest();
    request.addParameter(SwitchUserFilter.INFRA_SECURITY_SWITCH_USERNAME_KEY, "user-that-doesnt-exist");
    SwitchUserFilter filter = new SwitchUserFilter();
    filter.setUserDetailsService(new MockUserDetailsService());
    assertThatExceptionOfType(UsernameNotFoundException.class).isThrownBy(() -> filter.attemptSwitchUser(new MockServerHttpExchange(request)));
  }

  @Test
  public void attemptSwitchToUserThatIsDisabledFails() {
    assertThatExceptionOfType(DisabledException.class).isThrownBy(() -> switchToUser("mcgarrett"));
  }

  @Test
  public void attemptSwitchToUserWithAccountExpiredFails() {
    assertThatExceptionOfType(AccountExpiredException.class).isThrownBy(() -> switchToUser("wofat"));
  }

  @Test
  public void attemptSwitchToUserWithExpiredCredentialsFails() {
    assertThatExceptionOfType(CredentialsExpiredException.class).isThrownBy(() -> switchToUser("steve"));
  }

  @Test
  public void switchUserWithNullUsernameThrowsException() {
    assertThatExceptionOfType(UsernameNotFoundException.class).isThrownBy(() -> switchToUser(null));
  }

  @Test
  public void attemptSwitchUserIsSuccessfulWithValidUser() {
    assertThat(switchToUser("jacklord")).isNotNull();
  }

  @Test
  public void switchToLockedAccountCausesRedirectToSwitchFailureUrl() throws Exception {
    MockRequest request = new MockRequest("POST", "/login/impersonate");
    request.addParameter(SwitchUserFilter.INFRA_SECURITY_SWITCH_USERNAME_KEY, "mcgarrett");
    MockResponse response = new MockResponse();
    SwitchUserFilter filter = new SwitchUserFilter();
    filter.setTargetUrl("/target");
    filter.setUserDetailsService(new MockUserDetailsService());
    filter.afterPropertiesSet();
    // Check it with no url set (should get a text response)
    FilterChain chain = mock(FilterChain.class);
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    filter.doFilter(context, chain);
    verify(chain, never()).doFilter(context);
    assertThat(response.getErrorMessage()).isNotNull();
    // Now check for the redirect
    request.setRequestURI("/login/impersonate");
    filter = new SwitchUserFilter();
    filter.setTargetUrl("/target");
    filter.setUserDetailsService(new MockUserDetailsService());
    filter.setSwitchFailureUrl("/switchfailed");
    filter.afterPropertiesSet();
    response = new MockResponse();
    chain = mock(FilterChain.class);

    context = new MockServerHttpExchange(request, response);
    filter.doFilter(context, chain);
    verify(chain, never()).doFilter(context);

    assertThat(response.getRedirectedUrl()).isEqualTo("/switchfailed");
    assertThat(FieldUtils.getFieldValue(filter, "switchFailureUrl")).isEqualTo("/switchfailed");
  }

  @Test
  public void configMissingUserDetailsServiceFails() {
    SwitchUserFilter filter = new SwitchUserFilter();
    filter.setSwitchUserUrl("/login/impersonate");
    filter.setExitUserUrl("/logout/impersonate");
    filter.setTargetUrl("/main.jsp");
    assertThatIllegalArgumentException().isThrownBy(filter::afterPropertiesSet);
  }

  @Test
  public void testBadConfigMissingTargetUrl() {
    SwitchUserFilter filter = new SwitchUserFilter();
    filter.setUserDetailsService(new MockUserDetailsService());
    filter.setSwitchUserUrl("/login/impersonate");
    filter.setExitUserUrl("/logout/impersonate");
    assertThatIllegalArgumentException().isThrownBy(filter::afterPropertiesSet);
  }

  @Test
  public void defaultProcessesFilterUrlMatchesUrlWithPathParameter() {
    MockRequest request = createMockSwitchRequest();
    SwitchUserFilter filter = new SwitchUserFilter();
    filter.setSwitchUserUrl("/login/impersonate");
    request.setRequestURI("/login/impersonate;jsessionid=8JHDUD723J8");
    assertThat(filter.requiresSwitchUser(new MockServerHttpExchange(request))).isTrue();
  }

  @Test
  public void exitUserJackLordToDanoSucceeds() throws Exception {
    // original user
    UsernamePasswordAuthenticationToken source = UsernamePasswordAuthenticationToken.authenticated("dano",
            "hawaii50", ROLES_12);
    // set current user (Admin)
    List<GrantedAuthority> adminAuths = new ArrayList<>();
    adminAuths.addAll(ROLES_12);
    adminAuths.add(new SwitchUserGrantedAuthority("PREVIOUS_ADMINISTRATOR", source));
    UsernamePasswordAuthenticationToken admin = UsernamePasswordAuthenticationToken.authenticated("jacklord",
            "hawaii50", adminAuths);
    SecurityContextHolder.getContext().setAuthentication(admin);
    MockRequest request = createMockSwitchRequest();
    request.setRequestURI("/logout/impersonate");
    // setup filter
    SwitchUserFilter filter = new SwitchUserFilter();
    filter.setUserDetailsService(new MockUserDetailsService());
    filter.setExitUserUrl("/logout/impersonate");
    filter.setSuccessHandler(new SimpleUrlAuthenticationSuccessHandler("/webapp/someOtherUrl"));
    // run 'exit'
    FilterChain chain = mock(FilterChain.class);
    MockResponse response = new MockResponse();
    filter.doFilter(new MockServerHttpExchange(request, response), chain);
    verify(chain, never()).doFilter(new MockServerHttpExchange(request, response));
    // check current user, should be back to original user (dano)
    Authentication targetAuth = SecurityContextHolder.getContext().getAuthentication();
    assertThat(targetAuth).isNotNull();
    assertThat(targetAuth.getPrincipal()).isEqualTo("dano");
  }

  @Test
  public void exitUserWithNoCurrentUserFails() throws Exception {
    // no current user in secure context
    SecurityContextHolder.clearContext();
    MockRequest request = createMockSwitchRequest();
    request.setRequestURI("/logout/impersonate");
    // setup filter
    SwitchUserFilter filter = new SwitchUserFilter();
    filter.setUserDetailsService(new MockUserDetailsService());
    filter.setExitUserUrl("/logout/impersonate");
    // run 'exit', expect fail due to no current user
    FilterChain chain = mock(FilterChain.class);
    MockResponse response = new MockResponse();
    assertThatExceptionOfType(AuthenticationException.class)
            .isThrownBy(() -> filter.doFilter(new MockServerHttpExchange(request, response), chain));
    verify(chain, never()).doFilter(new MockServerHttpExchange(request, response));
  }

  @Test
  public void redirectToTargetUrlIsCorrect() throws Exception {
    MockRequest request = createMockSwitchRequest();
    request.addParameter(SwitchUserFilter.INFRA_SECURITY_SWITCH_USERNAME_KEY, "jacklord");
    request.setRequestURI("/login/impersonate");
    SwitchUserFilter filter = new SwitchUserFilter();
    filter.setSwitchUserUrl("/login/impersonate");
    filter.setSuccessHandler(new SimpleUrlAuthenticationSuccessHandler("/someOtherUrl"));
    filter.setUserDetailsService(new MockUserDetailsService());
    FilterChain chain = mock(FilterChain.class);
    MockResponse response = new MockResponse();
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    filter.doFilter(context, chain);
    verify(chain, never()).doFilter(context);
    assertThat(response.getRedirectedUrl()).isEqualTo("/someOtherUrl");
  }

  @Test
  public void redirectOmitsContextPathIfUseRelativeContextSet() throws Exception {
    // set current user
    UsernamePasswordAuthenticationToken auth = UsernamePasswordAuthenticationToken.unauthenticated("dano",
            "hawaii50");
    SecurityContextHolder.getContext().setAuthentication(auth);
    MockRequest request = createMockSwitchRequest();
    request.addParameter(SwitchUserFilter.INFRA_SECURITY_SWITCH_USERNAME_KEY, "jacklord");
    request.setRequestURI("/login/impersonate");
    SwitchUserFilter filter = new SwitchUserFilter();
    filter.setSwitchUserUrl("/login/impersonate");
    SimpleUrlAuthenticationSuccessHandler switchSuccessHandler = new SimpleUrlAuthenticationSuccessHandler(
            "/someOtherUrl");
    DefaultRedirectStrategy contextRelativeRedirector = new DefaultRedirectStrategy();
    contextRelativeRedirector.setContextRelative(true);
    switchSuccessHandler.setRedirectStrategy(contextRelativeRedirector);
    filter.setSuccessHandler(switchSuccessHandler);
    filter.setUserDetailsService(new MockUserDetailsService());
    FilterChain chain = mock(FilterChain.class);
    MockResponse response = new MockResponse();
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    filter.doFilter(context, chain);
    verify(chain, never()).doFilter(context);
    assertThat(response.getRedirectedUrl()).isEqualTo("/someOtherUrl");
  }

  @Test
  public void testSwitchRequestFromDanoToJackLord() throws Exception {
    // set current user
    UsernamePasswordAuthenticationToken auth = UsernamePasswordAuthenticationToken.unauthenticated("dano", "hawaii50");
    SecurityContextHolder.getContext().setAuthentication(auth);
    // http request
    MockRequest request = new MockRequest("POST", "/login/impersonate");
    request.addParameter(SwitchUserFilter.INFRA_SECURITY_SWITCH_USERNAME_KEY, "jacklord");
    // http response
    MockResponse response = new MockResponse();
    // setup filter
    SwitchUserFilter filter = new SwitchUserFilter();
    filter.setUserDetailsService(new MockUserDetailsService());
    filter.setSwitchUserUrl("/login/impersonate");
    filter.setSuccessHandler(new SimpleUrlAuthenticationSuccessHandler("/webapp/someOtherUrl"));
    FilterChain chain = mock(FilterChain.class);
    // test updates user token and context
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    filter.doFilter(context, chain);
    verify(chain, never()).doFilter(context);
    // check current user
    Authentication targetAuth = SecurityContextHolder.getContext().getAuthentication();
    assertThat(targetAuth).isNotNull();
    assertThat(targetAuth.getPrincipal() instanceof UserDetails).isTrue();
    assertThat(((User) targetAuth.getPrincipal()).getUsername()).isEqualTo("jacklord");
  }

  @Test
  public void modificationOfAuthoritiesWorks() {
    UsernamePasswordAuthenticationToken auth = UsernamePasswordAuthenticationToken.unauthenticated("dano",
            "hawaii50");
    SecurityContextHolder.getContext().setAuthentication(auth);
    MockRequest request = new MockRequest();
    request.addParameter(SwitchUserFilter.INFRA_SECURITY_SWITCH_USERNAME_KEY, "jacklord");
    SwitchUserFilter filter = new SwitchUserFilter();
    filter.setUserDetailsService(new MockUserDetailsService());
    filter.setSwitchUserAuthorityChanger((targetUser, currentAuthentication, authoritiesToBeGranted) -> {
      List<GrantedAuthority> auths = new ArrayList<>();
      auths.add(new SimpleGrantedAuthority("ROLE_NEW"));
      return auths;
    });
    Authentication result = filter.attemptSwitchUser(new MockServerHttpExchange(request));
    assertThat(result != null).isTrue();
    assertThat(result.getAuthorities()).hasSize(2);
    assertThat(AuthorityUtils.authorityListToSet(result.getAuthorities())).contains("ROLE_NEW");
  }

  @Test
  public void doFilterWhenCustomSecurityContextRepositoryThenUses() {
    SecurityContextHolderStrategy securityContextHolderStrategy = spy(new MockSecurityContextHolderStrategy(
            UsernamePasswordAuthenticationToken.unauthenticated("dano", "hawaii50")));
    MockRequest request = new MockRequest();
    request.addParameter(SwitchUserFilter.INFRA_SECURITY_SWITCH_USERNAME_KEY, "jacklord");
    SwitchUserFilter filter = new SwitchUserFilter();
    filter.setSecurityContextHolderStrategy(securityContextHolderStrategy);
    filter.setUserDetailsService(new MockUserDetailsService());
    Authentication result = filter.attemptSwitchUser(new MockServerHttpExchange(request));
    assertThat(result).isNotNull();
    assertThat(result.getName()).isEqualTo("jacklord");
    verify(securityContextHolderStrategy, atLeastOnce()).getContext();
  }

  // SEC-1763
  @Test
  public void nestedSwitchesAreNotAllowed() {
    // original user
    UsernamePasswordAuthenticationToken source = UsernamePasswordAuthenticationToken.authenticated("orig",
            "hawaii50", ROLES_12);
    SecurityContextHolder.getContext().setAuthentication(source);
    SecurityContextHolder.getContext().setAuthentication(switchToUser("jacklord"));
    Authentication switched = switchToUser("dano");
    SwitchUserGrantedAuthority switchedFrom = null;
    for (GrantedAuthority ga : switched.getAuthorities()) {
      if (ga instanceof SwitchUserGrantedAuthority) {
        switchedFrom = (SwitchUserGrantedAuthority) ga;
        break;
      }
    }
    assertThat(switchedFrom).isNotNull();
    assertThat(source).isSameAs(switchedFrom.getSource());
  }

  // gh-3697
  @Test
  public void switchAuthorityRoleCannotBeNull() {
    assertThatIllegalArgumentException().isThrownBy(() -> switchToUserWithAuthorityRole("dano", null))
            .withMessage("switchAuthorityRole is required");
  }

  // gh-3697
  @Test
  public void switchAuthorityRoleCanBeChanged() {
    String switchAuthorityRole = "PREVIOUS_ADMINISTRATOR";
    // original user
    UsernamePasswordAuthenticationToken source = UsernamePasswordAuthenticationToken.authenticated("orig",
            "hawaii50", ROLES_12);
    SecurityContextHolder.getContext().setAuthentication(source);
    SecurityContextHolder.getContext().setAuthentication(switchToUser("jacklord"));
    Authentication switched = switchToUserWithAuthorityRole("dano", switchAuthorityRole);
    SwitchUserGrantedAuthority switchedFrom = null;
    for (GrantedAuthority ga : switched.getAuthorities()) {
      if (ga instanceof SwitchUserGrantedAuthority) {
        switchedFrom = (SwitchUserGrantedAuthority) ga;
        break;
      }
    }
    assertThat(switchedFrom).isNotNull();
    assertThat(switchedFrom.getSource()).isSameAs(source);
    assertThat(switchAuthorityRole).isEqualTo(switchedFrom.getAuthority());
  }

  @Test
  public void setSwitchFailureUrlWhenNullThenThrowException() {
    SwitchUserFilter filter = new SwitchUserFilter();
    assertThatIllegalArgumentException().isThrownBy(() -> filter.setSwitchFailureUrl(null));
  }

  @Test
  public void setSwitchFailureUrlWhenEmptyThenThrowException() {
    SwitchUserFilter filter = new SwitchUserFilter();
    assertThatIllegalArgumentException().isThrownBy(() -> filter.setSwitchFailureUrl(""));
  }

  @Test
  public void setSwitchFailureUrlWhenValidThenNoException() {
    SwitchUserFilter filter = new SwitchUserFilter();
    filter.setSwitchFailureUrl("/foo");
  }

  @Test
  void filterWhenDefaultSecurityContextRepositoryThenHttpSessionRepository() {
    SwitchUserFilter switchUserFilter = new SwitchUserFilter();
    assertThat((Object) ReflectionTestUtils.getField(switchUserFilter, "securityContextRepository"))
            .isInstanceOf(HttpSessionSecurityContextRepository.class);
  }

  @Test
  void doFilterWhenSwitchUserThenSaveSecurityContext() throws Exception {
    SecurityContextRepository securityContextRepository = mock(SecurityContextRepository.class);
    MockRequest request = new MockRequest("POST", "/login/impersonate");
    MockResponse response = new MockResponse();
    MockFilterChain filterChain = new MockFilterChain();
    request.setParameter(SwitchUserFilter.INFRA_SECURITY_SWITCH_USERNAME_KEY, "jacklord");
    SwitchUserFilter filter = new SwitchUserFilter();
    filter.setSecurityContextRepository(securityContextRepository);
    filter.setUserDetailsService(new MockUserDetailsService());
    filter.setTargetUrl("/target");
    filter.afterPropertiesSet();

    filter.doFilter(new MockServerHttpExchange(request, response), filterChain);

    verify(securityContextRepository).saveContext(any(), any());
  }

  @Test
  void doFilterWhenExitUserThenSaveSecurityContext() throws Exception {
    UsernamePasswordAuthenticationToken source = UsernamePasswordAuthenticationToken.authenticated("dano",
            "hawaii50", ROLES_12);
    // set current user (Admin)
    List<GrantedAuthority> adminAuths = new ArrayList<>(ROLES_12);
    adminAuths.add(new SwitchUserGrantedAuthority("PREVIOUS_ADMINISTRATOR", source));
    UsernamePasswordAuthenticationToken admin = UsernamePasswordAuthenticationToken.authenticated("jacklord",
            "hawaii50", adminAuths);
    SecurityContextHolder.getContext().setAuthentication(admin);
    SecurityContextRepository securityContextRepository = mock(SecurityContextRepository.class);
    MockRequest request = new MockRequest("POST", "/logout/impersonate");
    MockResponse response = new MockResponse();
    MockFilterChain filterChain = new MockFilterChain();
    request.setParameter(SwitchUserFilter.INFRA_SECURITY_SWITCH_USERNAME_KEY, "jacklord");
    SwitchUserFilter filter = new SwitchUserFilter();
    filter.setSecurityContextRepository(securityContextRepository);
    filter.setUserDetailsService(new MockUserDetailsService());
    filter.setTargetUrl("/target");
    filter.afterPropertiesSet();

    filter.doFilter(new MockServerHttpExchange(request, response), filterChain);

    verify(securityContextRepository).saveContext(any(), any());
  }

  private class MockUserDetailsService implements UserDetailsService {

    private String password = "hawaii50";

    @Override
    public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
      // jacklord, dano (active)
      // mcgarrett (disabled)
      // wofat (account expired)
      // steve (credentials expired)
      if ("jacklord".equals(username) || "dano".equals(username)) {
        return new User(username, this.password, true, true, true, true, ROLES_12);
      }
      else if ("mcgarrett".equals(username)) {
        return new User(username, this.password, false, true, true, true, ROLES_12);
      }
      else if ("wofat".equals(username)) {
        return new User(username, this.password, true, false, true, true, ROLES_12);
      }
      else if ("steve".equals(username)) {
        return new User(username, this.password, true, true, false, true, ROLES_12);
      }
      else {
        throw new UsernameNotFoundException("Could not find: " + username);
      }
    }

  }

  static final class MockSecurityContextHolderStrategy implements SecurityContextHolderStrategy {

    private SecurityContext mock;

    private MockSecurityContextHolderStrategy(Authentication authentication) {
      this.mock = new SecurityContextImpl(authentication);
    }

    @Override
    public void clearContext() {
      this.mock = null;
    }

    @Override
    public SecurityContext getContext() {
      return this.mock;
    }

    @Override
    public void setContext(SecurityContext context) {
      this.mock = context;
    }

    @Override
    public SecurityContext createEmptyContext() {
      return new SecurityContextImpl();
    }

  }

}
