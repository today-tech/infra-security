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

package infra.security.authorization;

import org.junit.jupiter.api.Test;

import java.util.Collections;
import java.util.function.Supplier;

import infra.security.access.hierarchicalroles.NullRoleHierarchy;
import infra.security.access.hierarchicalroles.RoleHierarchy;
import infra.security.access.hierarchicalroles.RoleHierarchyImpl;
import infra.security.authentication.TestingAuthenticationToken;
import infra.security.core.Authentication;
import infra.security.core.GrantedAuthority;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

/**
 * Tests for {@link AuthorityAuthorizationManager}.
 *
 * @author Evgeniy Cheban
 */
public class AuthorityAuthorizationManagerTests {

  @Test
  public void hasRoleWhenNullThenException() {
    assertThatIllegalArgumentException().isThrownBy(() -> AuthorityAuthorizationManager.hasRole(null))
            .withMessage("role is required");
  }

  @Test
  public void hasRoleWhenContainRoleWithRolePrefixThenException() {
    String ROLE_PREFIX = "ROLE_";
    String ROLE_USER = ROLE_PREFIX + "USER";
    assertThatIllegalArgumentException().isThrownBy(() -> AuthorityAuthorizationManager.hasRole(ROLE_USER))
            .withMessage(ROLE_USER + " should not start with " + ROLE_PREFIX + " since " + ROLE_PREFIX
                    + " is automatically prepended when using hasRole. Consider using hasAuthority instead.");
  }

  @Test
  public void hasAuthorityWhenNullThenException() {
    assertThatIllegalArgumentException().isThrownBy(() -> AuthorityAuthorizationManager.hasAuthority(null))
            .withMessage("authority is required");
  }

  @Test
  public void hasAnyRoleWhenNullThenException() {
    assertThatIllegalArgumentException().isThrownBy(() -> AuthorityAuthorizationManager.hasAnyRole((String[]) null))
            .withMessage("roles cannot be empty");
  }

  @Test
  public void hasAnyRoleWhenEmptyThenException() {
    assertThatIllegalArgumentException().isThrownBy(() -> AuthorityAuthorizationManager.hasAnyRole(new String[] {}))
            .withMessage("roles cannot be empty");
  }

  @Test
  public void hasAnyRoleWhenContainNullThenException() {
    assertThatIllegalArgumentException()
            .isThrownBy(() -> AuthorityAuthorizationManager.hasAnyRole("ADMIN", null, "USER"))
            .withMessage("roles cannot contain null values");
  }

  @Test
  public void hasAnyRoleWhenCustomRolePrefixNullThenException() {
    assertThatIllegalArgumentException()
            .isThrownBy(() -> AuthorityAuthorizationManager.hasAnyRole(null, new String[] { "ADMIN", "USER" }))
            .withMessage("rolePrefix is required");
  }

  @Test
  public void hasAnyRoleWhenContainRoleWithRolePrefixThenException() {
    String ROLE_PREFIX = "ROLE_";
    String ROLE_USER = ROLE_PREFIX + "USER";
    assertThatIllegalArgumentException()
            .isThrownBy(() -> AuthorityAuthorizationManager.hasAnyRole(new String[] { ROLE_USER }))
            .withMessage(ROLE_USER + " should not start with " + ROLE_PREFIX + " since " + ROLE_PREFIX
                    + " is automatically prepended when using hasAnyRole. Consider using hasAnyAuthority instead.");
  }

  @Test
  public void hasAnyAuthorityWhenNullThenException() {
    assertThatIllegalArgumentException()
            .isThrownBy(() -> AuthorityAuthorizationManager.hasAnyAuthority((String[]) null))
            .withMessage("authorities cannot be empty");
  }

  @Test
  public void hasAnyAuthorityWhenEmptyThenException() {
    assertThatIllegalArgumentException()
            .isThrownBy(() -> AuthorityAuthorizationManager.hasAnyAuthority(new String[] {}))
            .withMessage("authorities cannot be empty");
  }

  @Test
  public void hasAnyAuthorityWhenContainNullThenException() {
    assertThatIllegalArgumentException()
            .isThrownBy(() -> AuthorityAuthorizationManager.hasAnyAuthority("ADMIN", null, "USER"))
            .withMessage("authorities cannot contain null values");
  }

  @Test
  public void hasRoleWhenUserHasRoleThenGrantedDecision() {
    AuthorityAuthorizationManager<Object> manager = AuthorityAuthorizationManager.hasRole("ADMIN");

    Supplier<Authentication> authentication = () -> new TestingAuthenticationToken("user", "password", "ROLE_ADMIN",
            "ROLE_USER");
    Object object = new Object();

    assertThat(manager.authorize(authentication, object).isGranted()).isTrue();
  }

  @Test
  public void hasRoleWhenUserHasNotRoleThenDeniedDecision() {
    AuthorityAuthorizationManager<Object> manager = AuthorityAuthorizationManager.hasRole("ADMIN");

    Supplier<Authentication> authentication = () -> new TestingAuthenticationToken("user", "password", "ROLE_USER");
    Object object = new Object();

    assertThat(manager.authorize(authentication, object).isGranted()).isFalse();
  }

  @Test
  public void hasAuthorityWhenUserHasAuthorityThenGrantedDecision() {
    AuthorityAuthorizationManager<Object> manager = AuthorityAuthorizationManager.hasAuthority("ADMIN");

    Supplier<Authentication> authentication = () -> new TestingAuthenticationToken("user", "password", "ADMIN",
            "USER");
    Object object = new Object();

    assertThat(manager.authorize(authentication, object).isGranted()).isTrue();
  }

  @Test
  public void hasAuthorityWhenUserHasNotAuthorityThenDeniedDecision() {
    AuthorityAuthorizationManager<Object> manager = AuthorityAuthorizationManager.hasAuthority("ADMIN");

    Supplier<Authentication> authentication = () -> new TestingAuthenticationToken("user", "password", "USER");
    Object object = new Object();

    assertThat(manager.authorize(authentication, object).isGranted()).isFalse();
  }

  @Test
  public void hasAuthorityWhenUserHasCustomAuthorityThenGrantedDecision() {
    AuthorityAuthorizationManager<Object> manager = AuthorityAuthorizationManager.hasAuthority("ADMIN");
    GrantedAuthority customGrantedAuthority = () -> "ADMIN";

    Supplier<Authentication> authentication = () -> new TestingAuthenticationToken("user", "password",
            Collections.singletonList(customGrantedAuthority));
    Object object = new Object();

    assertThat(manager.authorize(authentication, object).isGranted()).isTrue();
  }

  @Test
  public void hasAuthorityWhenUserHasNotCustomAuthorityThenDeniedDecision() {
    AuthorityAuthorizationManager<Object> manager = AuthorityAuthorizationManager.hasAuthority("ADMIN");
    GrantedAuthority customGrantedAuthority = () -> "USER";

    Supplier<Authentication> authentication = () -> new TestingAuthenticationToken("user", "password",
            Collections.singletonList(customGrantedAuthority));
    Object object = new Object();

    assertThat(manager.authorize(authentication, object).isGranted()).isFalse();
  }

  @Test
  public void hasAnyRoleWhenUserHasAnyRoleThenGrantedDecision() {
    AuthorityAuthorizationManager<Object> manager = AuthorityAuthorizationManager.hasAnyRole("ADMIN", "USER");

    Supplier<Authentication> authentication = () -> new TestingAuthenticationToken("user", "password", "ROLE_USER");
    Object object = new Object();

    assertThat(manager.authorize(authentication, object).isGranted()).isTrue();
  }

  @Test
  public void hasAnyRoleWhenUserHasNotAnyRoleThenDeniedDecision() {
    AuthorityAuthorizationManager<Object> manager = AuthorityAuthorizationManager.hasAnyRole("ADMIN", "USER");

    Supplier<Authentication> authentication = () -> new TestingAuthenticationToken("user", "password",
            "ROLE_ANONYMOUS");
    Object object = new Object();

    assertThat(manager.authorize(authentication, object).isGranted()).isFalse();
  }

  @Test
  public void hasAnyRoleWhenCustomRolePrefixProvidedThenUseCustomRolePrefix() {
    AuthorityAuthorizationManager<Object> manager = AuthorityAuthorizationManager.hasAnyRole("CUSTOM_",
            new String[] { "USER" });
    Supplier<Authentication> authentication = () -> new TestingAuthenticationToken("user", "password",
            "CUSTOM_USER");
    Object object = new Object();

    assertThat(manager.authorize(authentication, object).isGranted()).isTrue();
  }

  @Test
  public void hasAnyAuthorityWhenUserHasAnyAuthorityThenGrantedDecision() {
    AuthorityAuthorizationManager<Object> manager = AuthorityAuthorizationManager.hasAnyAuthority("ADMIN", "USER");

    Supplier<Authentication> authentication = () -> new TestingAuthenticationToken("user", "password", "USER");
    Object object = new Object();

    assertThat(manager.authorize(authentication, object).isGranted()).isTrue();
  }

  @Test
  public void hasAnyAuthorityWhenUserHasNotAnyAuthorityThenDeniedDecision() {
    AuthorityAuthorizationManager<Object> manager = AuthorityAuthorizationManager.hasAnyAuthority("ADMIN", "USER");

    Supplier<Authentication> authentication = () -> new TestingAuthenticationToken("user", "password", "ANONYMOUS");
    Object object = new Object();

    assertThat(manager.authorize(authentication, object).isGranted()).isFalse();
  }

  @Test
  public void setRoleHierarchyWhenNullThenIllegalArgumentException() {
    AuthorityAuthorizationManager<Object> manager = AuthorityAuthorizationManager.hasRole("USER");
    assertThatIllegalArgumentException().isThrownBy(() -> manager.setRoleHierarchy(null))
            .withMessage("roleHierarchy is required");
  }

  @Test
  public void setRoleHierarchyWhenNotNullThenVerifyRoleHierarchy() {
    AuthorityAuthorizationManager<Object> manager = AuthorityAuthorizationManager.hasRole("USER");
    RoleHierarchy roleHierarchy = RoleHierarchyImpl.withDefaultRolePrefix().build();
    manager.setRoleHierarchy(roleHierarchy);
    assertThat(manager).extracting("delegate").extracting("roleHierarchy").isEqualTo(roleHierarchy);
  }

  @Test
  public void getRoleHierarchyWhenNotSetThenDefaultsToNullRoleHierarchy() {
    AuthorityAuthorizationManager<Object> manager = AuthorityAuthorizationManager.hasRole("USER");
    assertThat(manager).extracting("delegate").extracting("roleHierarchy").isInstanceOf(NullRoleHierarchy.class);
  }

  @Test
  public void hasRoleWhenRoleHierarchySetThenGreaterRoleTakesPrecedence() {
    AuthorityAuthorizationManager<Object> manager = AuthorityAuthorizationManager.hasRole("USER");
    RoleHierarchyImpl roleHierarchy = RoleHierarchyImpl.fromHierarchy("ROLE_ADMIN > ROLE_USER");
    manager.setRoleHierarchy(roleHierarchy);
    Supplier<Authentication> authentication = () -> new TestingAuthenticationToken("user", "password",
            "ROLE_ADMIN");
    Object object = new Object();
    assertThat(manager.authorize(authentication, object).isGranted()).isTrue();
  }

  // gh-13079
  @Test
  void hasAnyRoleWhenEmptyRolePrefixThenNoException() {
    AuthorityAuthorizationManager.hasAnyRole("", new String[] { "USER" });
  }

}
