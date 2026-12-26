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

package infra.security.web.method.annotation;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;
import java.lang.reflect.Method;

import infra.core.MethodParameter;
import infra.core.annotation.AliasFor;
import infra.expression.BeanResolver;
import infra.expression.spel.SpelEvaluationException;
import infra.security.authentication.TestingAuthenticationToken;
import infra.security.core.Authentication;
import infra.security.core.annotation.AnnotationTemplateExpressionDefaults;
import infra.security.core.annotation.CurrentSecurityContext;
import infra.security.core.authority.AuthorityUtils;
import infra.security.core.context.SecurityContext;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.userdetails.User;
import infra.util.ReflectionUtils;
import infra.web.handler.method.HandlerParameter;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.BDDMockito.given;
import static org.mockito.BDDMockito.mock;
import static org.mockito.BDDMockito.verify;

/**
 * @author Dan Zheng
 *
 */
public class CurrentSecurityContextArgumentResolverTests {

  private BeanResolver beanResolver;

  private CurrentSecurityContextArgumentResolver resolver;

  @BeforeEach
  public void setup() {
    this.beanResolver = mock(BeanResolver.class);
    this.resolver = new CurrentSecurityContextArgumentResolver();
    this.resolver.setBeanResolver(this.beanResolver);
  }

  @AfterEach
  public void cleanup() {
    SecurityContextHolder.clearContext();
  }

  @Test
  public void supportsParameterNoAnnotationWrongType() {
    assertThat(this.resolver.supportsParameter(showSecurityContextNoAnnotationTypeMismatch())).isFalse();
  }

  @Test
  public void supportsParameterNoAnnotation() {
    assertThat(this.resolver.supportsParameter(showSecurityContextNoAnnotation())).isTrue();
  }

  @Test
  public void supportsParameterCustomSecurityContextNoAnnotation() {
    assertThat(this.resolver.supportsParameter(showSecurityContextWithCustomSecurityContextNoAnnotation()))
            .isTrue();
  }

  @Test
  public void supportsParameterNoAnnotationCustomType() {
    assertThat(this.resolver.supportsParameter(showSecurityContextWithCustomSecurityContextNoAnnotation()))
            .isTrue();
  }

  @Test
  public void supportsParameterAnnotation() {
    assertThat(this.resolver.supportsParameter(showSecurityContextAnnotation())).isTrue();
  }

  @Test
  public void resolveArgumentWithCustomSecurityContext() {
    String principal = "custom_security_context";
    setAuthenticationPrincipalWithCustomSecurityContext(principal);
    CustomSecurityContext customSecurityContext = (CustomSecurityContext) this.resolver
            .resolveArgument(null, showAnnotationWithCustomSecurityContext());
    assertThat(customSecurityContext.getAuthentication().getPrincipal()).isEqualTo(principal);
  }

  @Test
  public void resolveArgumentWithCustomSecurityContextNoAnnotation() {
    String principal = "custom_security_context";
    setAuthenticationPrincipalWithCustomSecurityContext(principal);
    CustomSecurityContext customSecurityContext = (CustomSecurityContext) this.resolver
            .resolveArgument(null, showSecurityContextWithCustomSecurityContextNoAnnotation());
    assertThat(customSecurityContext.getAuthentication().getPrincipal()).isEqualTo(principal);
  }

  @Test
  public void resolveArgumentWithNoAnnotation() {
    String principal = "custom_security_context";
    setAuthenticationPrincipal(principal);
    SecurityContext securityContext = (SecurityContext) this.resolver
            .resolveArgument(null, showSecurityContextNoAnnotation());
    assertThat(securityContext.getAuthentication().getPrincipal()).isEqualTo(principal);
  }

  @Test
  public void resolveArgumentWithCustomSecurityContextTypeMatch() {
    String principal = "custom_security_context_type_match";
    setAuthenticationPrincipalWithCustomSecurityContext(principal);
    CustomSecurityContext customSecurityContext = (CustomSecurityContext) this.resolver
            .resolveArgument(null, showAnnotationWithCustomSecurityContext());
    assertThat(customSecurityContext.getAuthentication().getPrincipal()).isEqualTo(principal);
  }

  @Test
  public void resolveArgumentNullAuthentication() {
    SecurityContext context = SecurityContextHolder.getContext();
    Authentication authentication = context.getAuthentication();
    context.setAuthentication(null);
    assertThat(this.resolver.resolveArgument(null, showSecurityContextAuthenticationAnnotation()))
            .isNull();
    context.setAuthentication(authentication);
  }

  @Test
  public void resolveArgumentWithAuthentication() {
    String principal = "john";
    setAuthenticationPrincipal(principal);
    Authentication auth1 = (Authentication) this.resolver
            .resolveArgument(null, showSecurityContextAuthenticationAnnotation());
    assertThat(auth1.getPrincipal()).isEqualTo(principal);
  }

  @Test
  public void resolveArgumentWithAuthenticationWithBean() throws Exception {
    String principal = "john";
    given(this.beanResolver.resolve(any(), eq("test"))).willReturn(principal);
    assertThat(this.resolver.resolveArgument(null, showSecurityContextAuthenticationWithBean()))
            .isEqualTo(principal);
    verify(this.beanResolver).resolve(any(), eq("test"));
  }

  @Test
  public void resolveArgumentWithNullAuthentication() {
    SecurityContext context = SecurityContextHolder.getContext();
    Authentication authentication = context.getAuthentication();
    context.setAuthentication(null);
    assertThatExceptionOfType(SpelEvaluationException.class).isThrownBy(() -> this.resolver
            .resolveArgument(null, showSecurityContextAuthenticationWithPrincipal()));
    context.setAuthentication(authentication);
  }

  @Test
  public void resolveArgumentWithOptionalPrincipal() {
    SecurityContext context = SecurityContextHolder.getContext();
    Authentication authentication = context.getAuthentication();
    context.setAuthentication(null);
    Object principalResult = this.resolver.resolveArgument(null, showSecurityContextAuthenticationWithOptionalPrincipal());
    assertThat(principalResult).isNull();
    context.setAuthentication(authentication);
  }

  @Test
  public void resolveArgumentWithPrincipal() {
    String principal = "smith";
    setAuthenticationPrincipal(principal);
    String principalResult = (String) this.resolver
            .resolveArgument(null, showSecurityContextAuthenticationWithPrincipal());
    assertThat(principalResult).isEqualTo(principal);
  }

  @Test
  public void resolveArgumentUserDetails() {
    setAuthenticationDetail(new User("my_user", "my_password", AuthorityUtils.createAuthorityList("ROLE_USER")));
    User u = (User) this.resolver.resolveArgument(null, showSecurityContextWithUserDetail());
    assertThat(u.getUsername()).isEqualTo("my_user");
  }

  @Test
  public void resolveArgumentSecurityContextErrorOnInvalidTypeImplicit() {
    String principal = "invalid_type_implicit";
    setAuthenticationPrincipal(principal);
    assertThat(this.resolver.resolveArgument(null, showSecurityContextErrorOnInvalidTypeImplicit()))
            .isNull();
  }

  @Test
  public void resolveArgumentSecurityContextErrorOnInvalidTypeFalse() {
    String principal = "invalid_type_false";
    setAuthenticationPrincipal(principal);
    assertThat(this.resolver.resolveArgument(null, showSecurityContextErrorOnInvalidTypeFalse()))
            .isNull();
  }

  @Test
  public void resolveArgumentSecurityContextErrorOnInvalidTypeTrue() {
    String principal = "invalid_type_true";
    setAuthenticationPrincipal(principal);
    assertThatExceptionOfType(ClassCastException.class).isThrownBy(
            () -> this.resolver.resolveArgument(null, showSecurityContextErrorOnInvalidTypeTrue()));
  }

  @Test
  public void metaAnnotationWhenCurrentCustomSecurityContextThenInjectSecurityContext() {
    assertThat(this.resolver.resolveArgument(null, showCurrentCustomSecurityContext())).isNotNull();
  }

  @Test
  public void metaAnnotationWhenCurrentAuthenticationThenInjectAuthentication() {
    String principal = "current_authentcation";
    setAuthenticationPrincipal(principal);
    Authentication auth1 = (Authentication) this.resolver.resolveArgument(null, showCurrentAuthentication());
    assertThat(auth1.getPrincipal()).isEqualTo(principal);
  }

  @Test
  public void metaAnnotationWhenCurrentSecurityWithErrorOnInvalidTypeThenInjectSecurityContext() {
    assertThat(this.resolver.resolveArgument(null, showCurrentSecurityWithErrorOnInvalidType()))
            .isNotNull();
  }

  @Test
  public void metaAnnotationWhenCurrentSecurityWithErrorOnInvalidTypeThenMisMatch() {
    assertThatExceptionOfType(ClassCastException.class).isThrownBy(() -> this.resolver
            .resolveArgument(null, showCurrentSecurityWithErrorOnInvalidTypeMisMatch()));
  }

  @Test
  public void resolveArgumentCustomMetaAnnotation() {
    String principal = "current_authentcation";
    setAuthenticationPrincipal(principal);
    String p = (String) this.resolver.resolveArgument(null, showUserCustomMetaAnnotation());
    assertThat(p).isEqualTo(principal);
  }

  @Test
  public void resolveArgumentCustomMetaAnnotationTpl() {
    String principal = "current_authentcation";
    setAuthenticationPrincipal(principal);
    this.resolver.setTemplateDefaults(new AnnotationTemplateExpressionDefaults());
    String p = (String) this.resolver.resolveArgument(null, showUserCustomMetaAnnotationTpl());
    assertThat(p).isEqualTo(principal);
  }

  private HandlerParameter showSecurityContextNoAnnotationTypeMismatch() {
    return getMethodParameter("showSecurityContextNoAnnotation", String.class);
  }

  private HandlerParameter showSecurityContextNoAnnotation() {
    return getMethodParameter("showSecurityContextNoAnnotation", SecurityContext.class);
  }

  private HandlerParameter showSecurityContextAnnotation() {
    return getMethodParameter("showSecurityContextAnnotation", SecurityContext.class);
  }

  private HandlerParameter showAnnotationWithCustomSecurityContext() {
    return getMethodParameter("showAnnotationWithCustomSecurityContext", CustomSecurityContext.class);
  }

  private HandlerParameter showAnnotationWithCustomSecurityContextTypeMatch() {
    return getMethodParameter("showAnnotationWithCustomSecurityContextTypeMatch", SecurityContext.class);
  }

  private HandlerParameter showSecurityContextAuthenticationAnnotation() {
    return getMethodParameter("showSecurityContextAuthenticationAnnotation", Authentication.class);
  }

  public HandlerParameter showSecurityContextAuthenticationWithBean() {
    return getMethodParameter("showSecurityContextAuthenticationWithBean", String.class);
  }

  private HandlerParameter showSecurityContextAuthenticationWithOptionalPrincipal() {
    return getMethodParameter("showSecurityContextAuthenticationWithOptionalPrincipal", Object.class);
  }

  private HandlerParameter showSecurityContextAuthenticationWithPrincipal() {
    return getMethodParameter("showSecurityContextAuthenticationWithPrincipal", Object.class);
  }

  private HandlerParameter showSecurityContextWithUserDetail() {
    return getMethodParameter("showSecurityContextWithUserDetail", Object.class);
  }

  private HandlerParameter showSecurityContextErrorOnInvalidTypeImplicit() {
    return getMethodParameter("showSecurityContextErrorOnInvalidTypeImplicit", String.class);
  }

  private HandlerParameter showSecurityContextErrorOnInvalidTypeFalse() {
    return getMethodParameter("showSecurityContextErrorOnInvalidTypeFalse", String.class);
  }

  private HandlerParameter showSecurityContextErrorOnInvalidTypeTrue() {
    return getMethodParameter("showSecurityContextErrorOnInvalidTypeTrue", String.class);
  }

  public HandlerParameter showCurrentCustomSecurityContext() {
    return getMethodParameter("showCurrentCustomSecurityContext", SecurityContext.class);
  }

  public HandlerParameter showCurrentAuthentication() {
    return getMethodParameter("showCurrentAuthentication", Authentication.class);
  }

  public HandlerParameter showUserCustomMetaAnnotation() {
    return getMethodParameter("showUserCustomMetaAnnotation", String.class);
  }

  public HandlerParameter showUserCustomMetaAnnotationTpl() {
    return getMethodParameter("showUserCustomMetaAnnotationTpl", String.class);
  }

  public HandlerParameter showCurrentSecurityWithErrorOnInvalidType() {
    return getMethodParameter("showCurrentSecurityWithErrorOnInvalidType", SecurityContext.class);
  }

  public HandlerParameter showCurrentSecurityWithErrorOnInvalidTypeMisMatch() {
    return getMethodParameter("showCurrentSecurityWithErrorOnInvalidTypeMisMatch", String.class);
  }

  public HandlerParameter showSecurityContextWithCustomSecurityContextNoAnnotation() {
    return getMethodParameter("showSecurityContextWithCustomSecurityContextNoAnnotation",
            CustomSecurityContext.class);
  }

  private HandlerParameter getMethodParameter(String methodName, Class<?>... paramTypes) {
    Method method = ReflectionUtils.findMethod(TestController.class, methodName, paramTypes);
    return new HandlerParameter(new MethodParameter(method, 0));
  }

  private void setAuthenticationPrincipal(Object principal) {
    SecurityContextHolder.getContext()
            .setAuthentication(new TestingAuthenticationToken(principal, "password", "ROLE_USER"));
  }

  private void setAuthenticationPrincipalWithCustomSecurityContext(Object principal) {
    CustomSecurityContext csc = new CustomSecurityContext();
    csc.setAuthentication(new TestingAuthenticationToken(principal, "password", "ROLE_USER"));
    SecurityContextHolder.setContext(csc);
  }

  private void setAuthenticationDetail(Object detail) {
    TestingAuthenticationToken tat = new TestingAuthenticationToken("user", "password", "ROLE_USER");
    tat.setDetails(detail);
    SecurityContextHolder.getContext().setAuthentication(tat);
  }

  public static class TestController {

    public void showSecurityContextNoAnnotation(String user) {
    }

    public void showSecurityContextAnnotation(@CurrentSecurityContext SecurityContext context) {
    }

    public void showAnnotationWithCustomSecurityContext(@CurrentSecurityContext CustomSecurityContext context) {
    }

    public void showAnnotationWithCustomSecurityContextTypeMatch(
            @CurrentSecurityContext(errorOnInvalidType = true) SecurityContext context) {
    }

    public void showSecurityContextAuthenticationAnnotation(
            @CurrentSecurityContext(expression = "authentication") Authentication authentication) {
    }

    public void showSecurityContextAuthenticationWithBean(
            @CurrentSecurityContext(expression = "@test") String name) {
    }

    public void showSecurityContextAuthenticationWithOptionalPrincipal(
            @CurrentSecurityContext(expression = "authentication?.principal") Object principal) {
    }

    public void showSecurityContextAuthenticationWithPrincipal(
            @CurrentSecurityContext(expression = "authentication.principal") Object principal) {
    }

    public void showSecurityContextWithUserDetail(
            @CurrentSecurityContext(expression = "authentication.details") Object detail) {
    }

    public void showSecurityContextErrorOnInvalidTypeImplicit(@CurrentSecurityContext String implicit) {
    }

    public void showSecurityContextErrorOnInvalidTypeFalse(
            @CurrentSecurityContext(errorOnInvalidType = false) String implicit) {
    }

    public void showSecurityContextErrorOnInvalidTypeTrue(
            @CurrentSecurityContext(errorOnInvalidType = true) String implicit) {
    }

    public void showCurrentCustomSecurityContext(@CurrentCustomSecurityContext SecurityContext context) {
    }

    public void showCurrentAuthentication(@CurrentAuthentication Authentication authentication) {
    }

    public void showUserCustomMetaAnnotation(
            @AliasedCurrentSecurityContext(expression = "authentication.principal") String name) {
    }

    public void showUserCustomMetaAnnotationTpl(
            @CurrentAuthenticationProperty(property = "principal") String name) {
    }

    public void showCurrentSecurityWithErrorOnInvalidType(
            @CurrentSecurityWithErrorOnInvalidType SecurityContext context) {
    }

    public void showCurrentSecurityWithErrorOnInvalidTypeMisMatch(
            @CurrentSecurityWithErrorOnInvalidType String typeMisMatch) {
    }

    public void showSecurityContextNoAnnotation(SecurityContext context) {
    }

    public void showSecurityContextWithCustomSecurityContextNoAnnotation(CustomSecurityContext context) {
    }

  }

  static class CustomSecurityContext implements SecurityContext {

    private Authentication authentication;

    @Override
    public Authentication getAuthentication() {
      return this.authentication;
    }

    @Override
    public void setAuthentication(Authentication authentication) {
      this.authentication = authentication;
    }

  }

  @Target({ ElementType.PARAMETER })
  @Retention(RetentionPolicy.RUNTIME)
  @CurrentSecurityContext
  @interface CurrentCustomSecurityContext {

  }

  @Target({ ElementType.PARAMETER })
  @Retention(RetentionPolicy.RUNTIME)
  @CurrentSecurityContext(expression = "authentication")
  @interface CurrentAuthentication {

  }

  @Target({ ElementType.PARAMETER })
  @Retention(RetentionPolicy.RUNTIME)
  @CurrentSecurityContext(errorOnInvalidType = true)
  static @interface CurrentSecurityWithErrorOnInvalidType {

  }

  @Target({ ElementType.PARAMETER })
  @Retention(RetentionPolicy.RUNTIME)
  @CurrentSecurityContext
  @interface AliasedCurrentSecurityContext {

    @AliasFor(annotation = CurrentSecurityContext.class)
    String expression() default "";

  }

  @Target({ ElementType.PARAMETER })
  @Retention(RetentionPolicy.RUNTIME)
  @CurrentSecurityContext(expression = "authentication.{property}")
  @interface CurrentAuthenticationProperty {

    String property() default "";

  }

}
