# AWS Security Hub CSPM

## 소개

AWS Security Hub CSPM 모범 사례 가이드입니다. 이 가이드는 AWS Security Hub로 AWS 리소스가 보안 모범 사례를 지키는지 자동으로 지속해서 점검하는 방법을 구체적으로 안내합니다. GitHub에 공개해 두었기 때문에 서비스 개선 사항과 사용자 커뮤니티의 피드백을 빠르게 반영하고 권장 사항을 제때 전할 수 있습니다. 단일 계정에 Security Hub를 처음 배포하는 분에게도, 이미 여러 계정에서 쓰고 있는 Security Hub를 최적화하려는 분에게도 도움이 되도록 구성했습니다.

> 노출 조사 결과(exposure findings), 공격 경로, 간소화된 대응까지 아우르는 통합(unified) AWS Security Hub에 대한 안내는 [AWS Security Hub 모범 사례 가이드](../security-hub/index.md)를 참고하세요.

## 이 가이드의 활용법

이 가이드는 AWS 계정과 리소스의 보안 태세를 모니터링하고 개선하는 보안 실무자를 위해 썼습니다. 보기 쉽도록 모범 사례를 세 범주로 나누었고, 각 범주의 모범 사례는 간단한 개요로 시작해 구체적인 적용 단계로 이어집니다. 꼭 순서대로 읽을 필요는 없습니다.

* [Security Hub란?](#security-hub란)
* [Security Hub를 활성화하면 무엇이 좋은가요?](#security-hub를-활성화하면-무엇이-좋은가요)
* [시작하기](#시작하기)
  * [배포 시 고려 사항](#배포-시-고려-사항)
  * [리전 고려 사항](#리전-고려-사항)
* [구현](#구현)
  * [구성](#구성)
  * [보안 도구 통합](#보안-도구-통합)
  * [보안 표준 활성화](#보안-표준-활성화)
* [운영](#운영)
  * [CRITICAL 및 HIGH 조사 결과에 대응하기](#critical-및-high-조사-결과에-대응하기)
  * [사용자 지정 인사이트 만들기](#사용자-지정-인사이트-만들기)
  * [제공되는 조치 방법 안내 활용](#제공되는-조치-방법-안내-활용)
  * [보안 표준 제어 세부 조정](#보안-표준-제어-세부-조정)
  * [조사 결과의 수명 주기와 보존 기간](#조사-결과의-수명-주기와-보존-기간)
  * [자동화 규칙](#자동화-규칙)
  * [Automated Security Response](#automated-security-response)
  * [서드 파티 통합](#서드-파티-통합)
* [비용 고려 사항](#비용-고려-사항)
  * [표준과 제어 조정](#표준과-제어-조정)
  * [중복 집계 제거](#중복-집계-제거)
  * [AWS Config](#aws-config)
* [참고 자료](#참고-자료)

## Security Hub란?

AWS Security Hub는 클라우드 보안 태세 관리(CSPM) 서비스입니다. AWS 리소스가 보안 모범 사례를 지키는지 자동으로 지속해서 점검해 잘못된 구성을 찾아 주고, 보안 알림(조사 결과, finding)을 표준 형식으로 모아 정보 보강과 조사, 조치를 쉽게 해 줍니다. 다른 AWS 서비스와 서드 파티 도구가 찾아낸 보안 조사 결과를 한데 모으는 중앙 집계 지점 역할도 합니다. 이 가이드는 Security Hub의 CSPM 기능, 그중에서도 보안 표준과 제어(control)를 배포하고 운영하고 최적화하는 방법에 초점을 맞춥니다. Security Hub는 보안 팀, 규정 준수 팀, 클라우드 아키텍트, 인시던트 대응 팀, 위험 관리 팀, 관리형 보안 서비스 제공업체(MSSP)가 활용할 수 있으며, 작은 스타트업부터 대기업까지 다양한 규모의 고객이 사용하고 있습니다.

## Security Hub를 활성화하면 무엇이 좋은가요?

Security Hub를 쓰면 AWS 계정과 워크로드, 리소스의 보안을 관리하고 개선하는 일이 한결 단순하고 수월해집니다. 리전 하나에서 활성화하는 데 몇 분이면 충분하고, 매일 마주하는 기본적인 보안 질문에 답을 얻을 수 있습니다. 주요 이점은 다음과 같습니다.

* 클릭 한 번으로 보안 모범 사례에서 벗어난 부분을 찾아냅니다. Security Hub CSPM은 [AWS Foundational Security Best Practices 표준](https://docs.aws.amazon.com/securityhub/latest/userguide/fsbp-standard.html)(FSBP)을 비롯해 지원하는 업계 모범 사례와 표준의 제어를 기준으로 계정과 리소스의 구성을 자동으로 지속해서 점검합니다. 지원하는 표준에는 [CIS AWS Foundations Benchmark](https://docs.aws.amazon.com/securityhub/latest/userguide/cis-aws-foundations-benchmark.html)(v1.2.0, v1.4.0, v3.0.0, v5.0.0), [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final), [NIST SP 800-171 Rev. 2](https://docs.aws.amazon.com/securityhub/latest/userguide/standards-reference-nist-800-171.html), [AI Security Best Practices](https://docs.aws.amazon.com/securityhub/latest/userguide/standards-ai-security.html), [AWS Resource Tagging Standard](https://docs.aws.amazon.com/securityhub/latest/userguide/standards-tagging.html), [PCI DSS](https://docs.aws.amazon.com/securityhub/latest/userguide/pci-standard.html)(v3.2.1, v4.0.1)가 있습니다. 자세한 내용은 [Security Hub CSPM이 지원하는 표준과 제어](https://docs.aws.amazon.com/securityhub/latest/userguide/standards-reference.html)를 참고하세요.
* AWS 서비스와 파트너 서비스의 보안 조사 결과를 표준 데이터 형식으로 자동 집계합니다. Amazon GuardDuty의 위협 탐지, Amazon Inspector의 취약성, Amazon Macie의 민감한 데이터 조사 결과처럼 여러 AWS 계정에서 활성화한 보안 서비스의 조사 결과를 모아 줍니다. 파트너 보안 제품의 조사 결과도 표준 형식인 AWS Security Finding Format으로 수집하므로, 데이터를 일일이 파싱하고 정규화하느라 시간을 쏟지 않아도 됩니다. 관리자 계정을 지정하면 그 계정에서 모든 계정의 조사 결과를 볼 수 있습니다.
* 대응과 조치를 자동화해 평균 해결 시간을 줄입니다. Security Hub의 [Amazon EventBridge 통합](https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-cloudwatch-events.html)과 그 밖의 [통합](https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-partner-providers.html)을 이용해 대응·조치·정보 보강 워크플로를 직접 만들고, 이를 SOAR(Security Orchestration Automation and Response)와 SIEM(Security Information and Event Management) 워크플로로 엮을 수 있습니다. Security Hub 자동화 규칙을 쓰면 조사 결과를 거의 실시간으로 자동 업데이트하거나 억제(suppress)할 수도 있습니다.

## 시작하기

AWS Security Hub를 시작하기 전에 챙겨야 할 것이 몇 가지 있습니다. 먼저 Security Hub를 관리할 권한이 있어야 합니다. AWS Organization의 어느 계정이 Security Hub의 위임된 관리자 계정으로 가장 알맞은지도 미리 검토해 보는 것이 좋습니다. 권한은 Security Hub를 관리할 역할에 최소한 AWS 관리형 정책 “AWSSecurityHubFullAccess”가 연결되어 있는지부터 확인하세요. 모든 계정에 AWS Config가 활성화되어 있는지도 확인해야 합니다. AWS Security Hub는 제어에 대한 보안 검사 대부분을 서비스 연결 AWS Config 규칙으로 수행하기 때문입니다. 자세한 내용은 [이 문서](https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-prereq-config.html)를 참고하세요.

### 배포 시 고려 사항

AWS Organization 전체에 Security Hub를 배포하려면 콘솔, CLI, API 중 무엇을 쓰든 AWS 관리 계정과 보안 도구(Security Tooling) 계정에서 Security Hub를 활성화해야 합니다. 보안 도구 계정이 낯설다면 Security Reference Architecture의 [권장 계정 구조](https://docs.aws.amazon.com/prescriptive-guidance/latest/security-reference-architecture/organizations.html)를 먼저 읽어 보기를 권합니다. 간단히 말해 AWS Organization 안에 따로 두는 전용 계정으로, Amazon Inspector, Amazon GuardDuty, Amazon Macie, Amazon Detective 같은 AWS 네이티브 보안 서비스의 위임된 관리자 계정 역할을 합니다.

### 리전 고려 사항

AWS Security Hub는 리전 단위 서비스입니다. 따라서 Security Hub를 쓰려는 모든 리전에서 각각 활성화해야 합니다. AWS API로 모든 계정과 리전에서 활성화할 수도 있고, 콘솔에서 리전을 바꿔 가며 활성화할 수도 있습니다. [교차 리전 집계](https://docs.aws.amazon.com/securityhub/latest/userguide/finding-aggregation.html) 기능도 있습니다. 여러 리전의 조사 결과, 조사 결과 업데이트, 인사이트, 제어의 규정 준수 상태, 보안 점수를 원하는 집계 리전 한 곳으로 모으는 기능입니다. 이 데이터를 모두 집계 리전에서 관리할 수 있어 여러 리전에 걸친 배포가 단순해집니다.

## 구현

AWS Organization에 Security Hub를 처음 도입할 때는 앞서 설명한 대로 조직 관리 계정에서 위임된 관리자를 지정합니다. 이 작업은 Security Hub를 사용할 리전마다 해야 합니다. 자세한 절차는 [Security Hub 문서](https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-accounts.html)를 참고하거나 아래 단계를 따르세요. 위임된 관리자를 지정한 뒤에도 Security Hub 구성을 마치려면 몇 단계가 더 남아 있으며, 이 가이드에서 차례로 다룹니다.

### 구성

조직 관리 계정에서 위임된 관리자를 지정하면 Security Hub가 활성화되지만, 조직의 기존 계정에는 아직 적용되지 않은 상태입니다. 그래서 다음으로 계정 구성 설정이나 API에서 Security Hub [중앙 구성 정책](https://docs.aws.amazon.com/securityhub/latest/userguide/central-configuration-intro.html)을 사용해 모든 멤버 계정에 Security Hub를 활성화해야 합니다. 구성 정책에서는 Security Hub를 활성화할 계정, 조직 단위(OU), 리전과 함께 어떤 표준을 활성화할지도 지정합니다. 기본 정책 옵션은 모든 리전과 모든 계정을 대상으로 AWS Foundational Security Best Practices 표준을 활성화하고, 앞으로 AWS Organization에 추가되는 계정에도 같은 구성을 적용합니다. 덕분에 가시성에 빈틈이 생기지 않고, 앞으로 조직의 계정마다 Security Hub를 일일이 활성화하는 수고도 덜 수 있습니다. 중앙 구성을 사용하면 이를 설정한 리전으로 조사 결과가 집계되도록 함께 설정됩니다.

![Security Hub 활성화](../../images/SH-Enable.png)
*그림 1: Security Hub 계정 페이지*

중앙 구성 대신 로컬 구성으로 새 조직 계정을 설정할 수도 있습니다. 다만 이 방식을 쓰면 계정과 리전마다 설정을 직접 구성해야 합니다. 로컬 구성을 선택했거나 아직 중앙 구성을 쓰지 않더라도, [Security Hub 문서](https://docs.aws.amazon.com/securityhub/latest/userguide/finding-aggregation-enable.html)에 따라 집계 리전을 구성할 수 있습니다.

### 보안 도구 통합

Security Hub에는 다양한 보안 도구를 통합할 수 있습니다. 지원되는 [AWS 서비스](https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-internal-providers.html)와 [서드 파티 벤더](https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-partner-providers.html)는 물론, 직접 만든 AWS Config 사용자 지정 규칙과 [자체 애플리케이션](https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-custom-providers.html)의 조사 결과까지 Security Hub로 수집할 수 있습니다. 통합별 상세 정보와 활성화 방법은 Security Hub 콘솔의 통합 페이지에서 확인할 수 있습니다. 반대로 Security Hub가 관리하는 조사 결과를 다른 AWS 서비스나 통합된 서드 파티 도구(지원되는 티켓팅 시스템, 채팅 소프트웨어, SIEM 솔루션 등)로 전달해 알림과 조사 결과 관리에 활용할 수도 있습니다.

![Security Hub 조사 결과 흐름](../../images/SH-Finding-Flow.png)
*그림 2: Security Hub 조사 결과 흐름*

### 보안 표준 활성화

기본 정책으로 Security Hub CSPM을 활성화하면 AWS Foundational Security Best Practices 표준이 선택됩니다. 이 기본값으로 시작한 다음, 실제로 지켜야 할 의무가 있는 표준을 추가로 활성화하기를 권합니다. 아무도 처리하지 않을 조사 결과만 잔뜩 쌓이는 가장 흔한 원인은 지킬 책임이 없는 표준까지 활성화하는 것입니다.

Security Hub CSPM은 CIS AWS Foundations Benchmark v1.2.0, v1.4.0, v3.0.0, v5.0.0을 지원합니다. CIS를 처음 도입한다면 최신 지침을 담은 v5.0.0으로 시작하세요. 이전 버전을 쓰고 있다면 v5.0.0으로 옮길 계획을 세우세요. 전환하는 동안 두 버전을 함께 활성화해 제어 범위를 비교한 뒤 이전 표준을 비활성화하면 됩니다. 결제 카드 데이터를 다루는 조직을 위해 PCI DSS도 v3.2.1과 함께 v4.0.1을 지원합니다. 다만 PCI DSS v3.2.1은 PCI SSC가 이미 폐기했으므로, PCI 규정을 준수해야 하는 조직은 v4.0.1을 활성화해야 합니다. 통제 대상 비기밀 정보(CUI)를 다루거나 미국 연방 기관과 일하는 조직이라면 [NIST SP 800-171 Rev. 2](https://docs.aws.amazon.com/securityhub/latest/userguide/standards-reference-nist-800-171.html) 표준을 활성화해 AWS 환경이 해당 요구 사항을 충족하는지 평가할 수 있습니다.

생성형 AI나 머신 러닝 워크로드를 배포한다면 [AI Security Best Practices](https://docs.aws.amazon.com/securityhub/latest/userguide/standards-ai-security.html) 표준을 활성화하세요. Amazon Bedrock, Amazon Bedrock AgentCore, Amazon SageMaker를 대상으로 네트워크 격리, 저장 데이터와 전송 데이터 암호화, VPC 배치, AWS KMS 키 사용, 프라이빗 레지스트리 요구 사항을 점검하는 제어를 선별해 묶은 표준입니다. ARN은 `arn:aws:securityhub:region::standards/ai-security-best-practices/v/1.0.0`입니다.

이 표준은 나중으로 미루지 말고 일찍 활성화하는 편이 좋습니다. AI 워크로드는 첫 결과를 빨리 보려는 팀이 서둘러 구축하는 경우가 많습니다. 그런데 실험을 쉽게 해 주는 기본 설정이 바로 이 표준에 자주 걸리는 항목입니다. 인터넷에 직접 연결된 SageMaker 노트북 인스턴스, VPC에 배치하지 않은 AgentCore 런타임, 인바운드 요청에 권한 부여를 요구하지 않는 AgentCore Gateway가 그 예입니다. 환경이 작을 때 켜면 리소스 몇 개에서 조사 결과 몇 건이 나오는 정도지만, 도입하고 1년이 지난 뒤에 켜면 처리할 조사 결과가 잔뜩 밀려 있게 됩니다. Security Hub의 [AI 인벤토리](../security-hub/index.md#ai-inventory)와 함께 사용하세요. 이미 파악한 AI 리소스는 표준으로 점검하고, 미처 몰랐던 AI 리소스는 인벤토리로 찾아낼 수 있습니다.

어떤 표준을 쓰든 염두에 둘 점이 하나 있습니다. 제어는 계속 추가되고 폐기됩니다. AWS가 서비스 기본값을 바꾸거나 제어가 의존하던 기능을 종료하는 등 제어가 더는 의미 없어지면 폐기됩니다. 최근에는 `ECS.1`, `RDS.18`, `AppSync.1`, `AppSync.6`, `MQ.3`이 폐기되었고, `EFS.6`은 FSBP에서 제외되었지만 다른 표준에는 남아 있습니다. 결국 비활성화한 제어 목록을 손으로 관리하면 실제와 어긋날 수밖에 없습니다. [제어 변경 로그](https://docs.aws.amazon.com/securityhub/latest/userguide/controls-change-log.html)로 변경 사항을 추적하고, 계정마다 제어를 켜고 끄기보다 구성 정책을 사용해 한곳에서 변경을 적용하세요.

![Security Hub 표준](../../images/SH-Standards.png)
*그림 3: Security Hub 표준*

## 운영

### CRITICAL 및 HIGH 조사 결과에 대응하기

대부분의 고객은 심각도가 CRITICAL과 HIGH인 조사 결과부터 우선 대응합니다. 아래 단계와 그림처럼 필터를 활용하기를 권합니다. CRITICAL과 HIGH 조사 결과에 무엇이 있는지 파악하면 앞으로 어떤 유형의 조사 결과에 대응하게 될지 알 수 있고, 그에 맞는 런북과 자동화를 준비할 수 있습니다.

* 심각도 레이블과 상태로 조사 결과를 필터링합니다. 필터는 대소문자를 구분하니 주의하세요.
* 검토하고 조치합니다.

![Security Hub 조사 결과](../../images/SH-Finding.png)
*그림 4: Security Hub 조사 결과*

### 사용자 지정 인사이트 만들기

Security Hub CSPM 인사이트를 사용하면 조사 결과를 여러 가지 시각화로 볼 수 있습니다. 통합 Security Hub도 도입했다면 사용자 지정 인사이트를 만드는 데 공을 들이기 전에 통합 Security Hub의 대시보드와 추세(Trends) 보기부터 확인하세요. 겹치는 부분이 많고, 여러 서비스에 걸친 추세는 대부분 통합 보기에서 이미 볼 수 있습니다. 통합 대시보드에 없는 CSPM 고유의 그룹화가 필요하거나 특정 표준을 기준으로 규정 준수 프로그램을 추적한다면 여전히 인사이트가 더 알맞습니다. 인사이트를 만들 때는 다음 모범 사례를 참고하세요.

* 사용 중인 환경의 맥락을 반영해 인사이트를 만듭니다.
* ‘Group By’ 필터를 활용합니다. 예를 들어 ‘ResourceType’으로 묶으면 AWS 리소스별로, AWS 계정 ID로 묶으면 다중 계정 환경에서 계정별로 조사 결과를 볼 수 있습니다.
* ‘Group By’를 쓰기 전에 필터를 추가해 인사이트의 초점을 좁힙니다. 예: Status EQUALS FAILED.
* 팀이 진행 중인 보안 프로그램의 진척도를 시각화하고 추적할 수 있는 인사이트를 만듭니다. 예: 시간 경과에 따른 심각한 취약성 감소 추이.

### 제공되는 조치 방법 안내 활용

보안 표준이나 규정 준수 표준에서 나온 Security Hub 조사 결과에는 저마다 조치 방법 안내가 딸려 있습니다. 해당 조사 결과에 어떻게 대응해야 할지 판단하는 데 유용합니다.

![Security Hub 조사 결과 조치](../../images/SH-Finding-Remediation.png)
*그림 5: Security Hub 조사 결과 조치 안내*

### 보안 표준 제어 세부 조정

보안 표준을 활성화하다 보면 사용 중인 환경에는 해당하지 않는 제어가 하나둘 나오기도 합니다. 이런 제어는 비활성화하고, 나중에 참고할 수 있도록 이유를 메모로 남겨 두는 것도 좋습니다. 아래 그림처럼 제어를 선택한 뒤 제어 비활성화 버튼을 클릭하면 됩니다. 그러면 해당 제어의 조사 결과가 더는 생성되지 않으며, 기존 조사 결과는 3~5일 뒤 자동으로 보관 처리됩니다.

![Security Hub 제어 상태](../../images/SH-Control-Status.png)
*그림 6: Security Hub 제어 상태*

일부 Security Hub 제어는 파라미터에 따라 평가 방식이 달라집니다. 보통은 Security Hub가 정한 기본 파라미터 값으로 평가하지만, 그중 일부는 값을 직접 지정할 수 있습니다. 값을 바꾸면 Security Hub는 그때부터 지정한 값을 기준으로 제어를 평가합니다. 제어를 사용 중인 환경에 맞는 기준으로 바꿔야 할 때 활용하기 좋은 기능입니다. 사용자 지정 제어 파라미터는 아래 그림처럼 구성 정책을 이용해 단일 계정이나 여러 계정에 구성할 수 있습니다. 자세한 내용은 [사용자 지정 제어 파라미터 구성](https://docs.aws.amazon.com/securityhub/latest/userguide/custom-control-parameters.html) 문서를 참고하세요.

![Security Hub 제어 파라미터](../../images/SH-Control-Parameters.png)
*그림 7: Security Hub 사용자 지정 제어 파라미터 정책 구성*

### 조사 결과의 수명 주기와 보존 기간

자동화를 어떻게 만들지, 그리고 Security Hub CSPM의 이력에 얼마나 오래 기댈 수 있을지를 좌우하는 동작이 두 가지 있습니다. 둘 다 바뀐 지 오래되지 않아, 예전에 만든 통합은 이전 동작을 전제로 하고 있을 수 있습니다.

**재평가는 요청할 때가 아니라 정해진 주기에 따라 실행됩니다.** 이제 Security Hub CSPM은 대부분의 제어 검사를 서비스 연결 AWS Config 규칙으로 수행합니다. 그래서 제어 조사 결과는 대상 리소스의 구성이 바뀌거나 주기적 재평가가 돌아올 때 갱신되며, 보통 12~24시간 안에 이루어집니다. 주기적 제어를 그 자리에서 다시 검사하게 하는 버튼은 없습니다. 방금 조치를 마치고 조사 결과가 해소되었는지 확인하고 싶을 때 이 점이 중요합니다. Config가 구성 변경을 기록하거나 다음 주기가 돌아오면 조사 결과는 알아서 업데이트되므로, 콘솔 앞에서 기다리지 말고 이 시차를 검증 절차에 반영해 두세요. 구성 변경 시 평가하는 제어라면 구성을 변경하고 그 변경이 기록되어야 업데이트가 일어납니다. 재평가를 직접 실행할 수 있던 예전 방식과는 다르므로, 런북에 대응 담당자가 검사를 수동으로 다시 실행하는 단계가 있다면 고쳐야 합니다.

**제어 조사 결과는 새로 생기지 않고 기존 것이 업데이트됩니다.** 제어에 대한 리소스의 규정 준수 상태가 바뀌면 Security Hub CSPM은 새 조사 결과를 만드는 대신 기존 조사 결과를 업데이트합니다. 리소스와 제어 한 쌍의 규정 준수 이력이 조사 결과 하나에 담기므로, 상태가 오락가락하는지 추적하기 좋습니다. 반대로 상태가 바뀔 때마다 새 조사 결과가 생긴다고 가정한 자동화는 예상과 다르게 동작합니다. 조사 결과마다 티켓을 만드는 후속 로직이 있다면 조사 결과 ID를 키로 쓰고 업데이트도 처리하는지 확인하세요. 그렇지 않으면 상태 변화를 놓치거나 이미 닫은 티켓을 다시 열게 됩니다.

**보관된 조사 결과는 30일 동안 보존됩니다.** 덕분에 노이즈는 줄지만, Security Hub CSPM을 규정 준수용 보존 시스템으로 쓸 수는 없다는 뜻이기도 합니다. 감사를 위해 30일이 넘는 조사 결과 이력이 필요하다면 사용자 지정 작업과 [Amazon EventBridge 규칙](https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-cloudwatch-events.html)으로 Amazon S3에 내보내되, 필요해지기 전에 미리 설정해 두세요. 이와 별개로 제어를 비활성화하면 기존 조사 결과는 며칠 안에 자동으로 보관 처리됩니다.

### 자동화 규칙

[자동화 규칙](https://docs.aws.amazon.com/securityhub/latest/userguide/automation-rules.html)을 사용하면 코드 없이도 Security Hub 조사 결과를 자동으로 업데이트하거나 억제할 수 있습니다. 관리자가 규칙을 만들어 클라우드 보안 태세 관리를 간소화하고, 조직에 속한 모든 계정의 조사 결과를 처리하는 기능입니다. 규칙은 조사 결과가 수집되는 시점에 실행되므로 거의 실시간으로 적용됩니다. 보안 팀의 반복 작업을 없애고 평균 대응 시간을 줄이는 데 도움이 됩니다. 가장 흔한 사용 사례 중 하나는 개발자 계정에서도 똑같이 나오는 조사 결과라도, 집중해서 살펴야 할 주요 프로덕션 계정의 것은 심각도를 높이는 것입니다. 프로덕션 계정 ID에 해당하는 조사 결과의 심각도를 올리거나 개발자 계정 ID에 해당하는 조사 결과의 심각도를 내리면, 팀이 중요한 조사 결과에만 집중할 수 있습니다. 리소스 태그를 활용하는 방법도 있습니다. 태그로 조사 결과와 연관된 리소스를 더 자세히 파악하고, 자동화 규칙이 그 조사 결과를 어떻게 처리할지 정할 수 있습니다.

![Security Hub 자동화 규칙 페이지](../../images/SH-Automation-Rules-Page.png)
*그림 8: Security Hub 자동화 규칙 페이지*

자동화 규칙의 예는 다음과 같습니다.

* 특정 프로덕션 계정에 영향을 주는 조사 결과라면 심각도를 HIGH에서 CRITICAL로 올립니다.
* 심각도 레이블이 ‘Informational’인 Security Hub 조사 결과의 워크플로 상태를 “Suppressed”로 바꿉니다.
* 조사 결과의 리소스 ID가 특정 리소스(예: 개인 식별 정보(PII)가 있는 S3 버킷)를 가리키면 심각도를 CRITICAL로 설정합니다.

예를 들어 프로덕션 환경에서 나온 조사 결과의 심각도를 HIGH에서 CRITICAL로 올리는 자동화 규칙을 만들었다고 해 보겠습니다. 조사 결과가 규칙의 기준과 일치하면 아래 그림처럼 자동화된 작업이 실행되어 심각도가 HIGH에서 CRITICAL로 올라갑니다.

![Security Hub 자동화 규칙](../../images/SH-Automation-Rule.png)
*그림 9: Security Hub 자동화 규칙*

자동화 규칙을 사용할 때는 다음 사항을 고려하세요.

* 규칙에 설명을 적어 두면 대응 담당자와 리소스 소유자에게 맥락을 전달할 수 있습니다.
* 자동화 규칙은 Security Hub 관리자 계정에서만 생성, 삭제, 편집, 조회할 수 있습니다.
* 자동 조치는 Security Hub 관리자 계정에서 리전마다 만들어야 합니다.
* 기준을 정의하고 멤버 계정 ID를 포함하세요.
* Security Hub CSPM은 12~24시간마다 제어 조사 결과를 재평가하며, 연결된 리소스의 상태가 바뀌면 더 일찍 재평가합니다. 이때 새 조사 결과를 만들지 않고 기존 조사 결과를 업데이트하므로, 조사 결과가 생성될 때 실행되는 규칙은 상태가 바뀌어도 다시 실행되지 않습니다.
* 규칙 순서가 중요합니다. 같은 조사 결과나 같은 필드에 여러 규칙이 적용될 수 있으며, 숫자가 가장 작은 규칙부터 적용됩니다.
* 순서가 같은 규칙이 여럿이면 Security Hub는 UpdatedAt 필드 값이 이른 규칙부터 적용합니다. 즉, 가장 최근에 편집한 규칙이 마지막에 적용됩니다.
* 현재 Security Hub는 관리자 계정당 자동화 규칙을 최대 100개까지 지원합니다.

### Automated Security Response

Automated Security Response는 AWS Security Hub와 함께 동작하는 추가 기능 형태의 AWS 솔루션으로, 업계 규정 준수 표준과 보안 위협 대응 모범 사례에 기반한 대응 및 조치 작업을 미리 정의해 제공합니다. Security Hub 고객이 자주 나오는 보안 조사 결과를 해결하고 AWS 보안 태세를 개선하도록 돕습니다. Security Hub CSPM 제어 조사 결과뿐 아니라 Amazon Inspector, Amazon GuardDuty, Amazon Macie의 일부 조사 결과도 조치할 수 있습니다. 솔루션의 웹 UI나 Security Hub CSPM 사용자 지정 작업에서 필요할 때 조치를 실행해도 되고, 제어별로 하나씩 자동 조치를 켜도 됩니다. 자세한 내용은 [이 문서](https://aws.amazon.com/solutions/implementations/automated-security-response-on-aws/)를 참고하세요.

![Security Hub ASR](../../images/SH-ASR.png)
*그림 10: Automated Security Response 다이어그램*

Automated Security Response를 사용할 때는 다음 사항을 고려하세요.

* 관리자 스택은 Security Hub CSPM 관리자 계정의 집계 리전에 한 번만 배포합니다. 멤버 스택은 조사 결과를 조치하려는 모든 계정과 리전에 배포합니다.
* 자동화하기 전에 비프로덕션 계정에서 조치를 하나하나 테스트하고, 모든 제어에 한꺼번에 켜지 말고 제어 하나씩 자동 조치를 켜세요.
* 리소스 필터를 사용해 자동 조치 범위를 특정 계정, 조직 단위, 리소스 태그, ARN 패턴으로 제한하세요. Security Hub CSPM이 리소스 태그 없이 조사 결과를 전달하는 경우가 있으므로, 리소스를 확실히 제외해야 한다면 계정, 조직 단위, ARN 기준을 사용하세요.
* 워크플로 상태가 SUPPRESSED인 조사 결과는 자동으로 조치하지 않습니다. 자동화 규칙으로 억제한 조사 결과도 마찬가지로 이 솔루션이 건드리지 않습니다.
* 조치에 성공하면 솔루션이 조사 결과를 RESOLVED로 표시합니다. 규정 준수 상태는 Security Hub CSPM이 리소스를 재평가할 때 기존 조사 결과에서 업데이트되며, 주기적 제어는 최대 24시간이 걸릴 수 있습니다.
* 지원되는 제어의 조치를 되돌릴 수 있게 하려면 롤백을 켜세요.

### 서드 파티 통합

Security Hub에서는 지원되는 서드 파티 파트너와 통합할 수 있습니다. 통합으로 대응을 자동화하는 한 가지 예는 조사 결과를 티켓팅 시스템으로 전달하는 것입니다. ServiceNow ITSM을 Security Hub와 통합하면 Security Hub의 보안 조사 결과를 ServiceNow ITSM에서 볼 수 있습니다. Security Hub에서 조사 결과를 받으면 ServiceNow가 인시던트나 문제(problem)를 자동으로 생성하도록 구성할 수도 있습니다. 이렇게 만들어진 인시던트와 문제를 업데이트하면 Security Hub의 조사 결과에도 반영됩니다.

![Security Hub와 ServiceNow 통합](../../images/SH-Snow-Integration.png)
*그림 11: Security Hub와 ServiceNow 통합 다이어그램*

## 비용 고려 사항

최적화에 들어가기 전에, 대상 계정에 어떤 요금 모델이 적용되는지부터 확인하세요. 모델에 따라 비용을 줄이는 수단이 다르고, 그중 몇 가지는 아예 쓸 수 없게 됩니다.

**통합 AWS Security Hub를 활성화했다면** 보안 태세 관리는 리소스당 단일 요금인 Security Hub Essentials 플랜에 포함됩니다. 해당 계정에서는 Security Hub CSPM을 따로 활성화하거나 비용을 낼 필요가 없고, 기반이 되는 검사 비용이 이중으로 청구되지도 않습니다. 제어 조정은 조사 결과 양과 운영 노이즈를 줄이는 데 여전히 중요하지만, 더는 보안 태세 관리 비용을 줄이는 수단이 아닙니다. 요금 모델과 콘솔의 Cost Estimator는 Security Hub 가이드의 [비용 고려 사항](../security-hub/index.md#cost-considerations)을 참고하세요.

**Security Hub CSPM을 단독으로 사용한다면** 요금은 매월 처리한 보안 검사 수, 조사 결과 수집 이벤트 수, 자동화 규칙 평가 수의 세 가지 기준으로 매겨집니다. AWS Organizations를 지원하므로 여러 계정의 사용량을 합산해 조직 전체가 세 기준 모두에서 구간별 요금 혜택을 받을 수 있습니다. 이 절의 나머지 내용은 이 경우에 해당합니다.

두 요금 모델을 섞어 쓰는 상태로 자리 잡는 것도 정상입니다. 프로덕션 계정에는 Security Hub를 활성화하고 하위 환경은 CSPM 단독 요금으로 두는 조직이 많습니다. 이때는 두 모델이 동시에 적용되므로, 비용을 줄이기 전에 어느 계정이 어느 쪽인지 알아야 합니다.

Security Hub CSPM은 전체 기능과 보안 모범 사례 검사를 모두 써 볼 수 있는 [30일 무료 평가판](https://aws.amazon.com/security-hub/pricing/?nc=sn&loc=3)을 제공합니다. 모든 AWS 계정이 리전마다 무료 평가판을 받으며, 평가 기간에는 같은 사용량을 유지할 때 월 청구액이 얼마일지 예상치를 확인할 수 있습니다.

### 표준과 제어 조정

* 기본 구성 정책으로 Security Hub CSPM을 활성화하면 AWS Foundational Security Best Practices 표준이 활성화됩니다. CIS, NIST 같은 다른 표준은 직접 선택해야 활성화됩니다.
* 표준을 활성화하면 그 표준의 모든 제어가 활성화됩니다. 이후 표준 안에서 개별 제어를 비활성화하거나 표준 전체를 비활성화할 수 있습니다.
* 얻는 것과 잃는 것을 함께 따져 보세요. 제어를 비활성화해 비용을 낮추면 가시성도 함께 낮아지며, 그렇게 아낀 비용이 프로덕션 계정의 사각지대를 감수할 만큼 큰 경우는 드뭅니다. 하위 환경부터 조정하세요.
* 글로벌 리소스를 평가하는 제어는 한 리전에서만 실행하면 됩니다. 중앙 구성을 사용하면 Security Hub CSPM이 홈 리전을 제외한 모든 리전에서 글로벌 리소스 관련 제어를 자동으로 비활성화하므로 직접 관리할 것이 없습니다. 아직 로컬 구성을 쓴다면 리전마다 해당 제어를 직접 비활성화해야 하는데, 이것이 중앙 구성으로 옮길 만한 좋은 이유 중 하나입니다. 제어는 수시로 추가되고 폐기되므로, 어떤 제어가 글로벌 리소스에 적용되는지는 목록을 따로 관리하지 말고 [제어 참조 문서](https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-controls-reference.html)에서 확인하세요.
* 대응하지 않는 통합의 조사 결과는 걸러내세요. 수집되는 조사 결과 하나하나가 과금 대상 이벤트이므로, 아무도 보지 않는 통합은 순전히 비용일 뿐입니다.
* 정말로 쓰지 않는 서비스의 검사는 끄세요. 서비스를 쓰지 않아서 제어를 비활성화한다면, 그 서비스를 계속 쓸 수 없게 막는 SCP 같은 예방 제어를 함께 두세요. 그렇지 않으면 탐지만 끄고 문은 열어 둔 셈이 됩니다.

### 중복 집계 제거

조직에서 통합 Security Hub를 도입했다면 다른 AWS 보안 서비스의 조사 결과 집계는 이미 그곳에서 이루어지고 있으므로, 같은 집계에 비용을 두 번 내고 있을지도 모릅니다. CSPM에서 서드 파티와 AWS 서비스의 조사 결과 수집을 비활성화하면 CSPM 수집 비용을 줄일 수 있습니다.

다만 신중하게 접근해야 합니다. CSPM에서 조사 결과 소스를 비활성화하기 전에 EventBridge 규칙, SIEM 피드, 티켓팅 워크플로, 사용자 지정 Lambda 함수 등 조사 결과를 받아 쓰는 곳을 모두 점검하고, 각각이 CSPM이 아니라 Security Hub에서 읽는지 확인하세요. 의존 관계를 확인하지 않고 수집을 끄면 알림이 조용히 끊깁니다. 누군가 알아챌 만한 오류가 나는 것이 아니라, 조사 결과가 그냥 들어오지 않게 됩니다.

### AWS Config

AWS Config가 비용에 미치는 영향은 어떤 구성 레코더를 쓰느냐에 따라 달라집니다. Security Hub가 서비스 연결 구성 레코더를 도입하기 전에 이 내용을 마지막으로 확인했다면, 아래 지침은 그때와 달라졌습니다.

**Security Hub와 Security Hub CSPM을 모두 활성화한 경우** CSPM은 둘 다 활성화된 계정과 리전마다 `AWSConfigurationRecorderForSecurityHubCSPM`이라는 서비스 연결 구성 레코더를 만들고 관리합니다. AWS Config를 직접 활성화하거나 구성하지 않아도 됩니다. CSPM은 지원하는 제어에 필요한 리소스에 맞춰 기록 범위를 유지하며, 고객 관리형 구성 레코더는 사용하지 않습니다. 이 상태에서 `Config.1` 제어는 항상 통과합니다. 즉, 아래에서 설명하는 레코더 범위 조정을 직접 할 필요가 없고, 새 계정도 활성화하면 레코더가 자동으로 생깁니다.

**Security Hub CSPM을 단독으로 사용하는 경우** 레코더와 그 비용은 직접 관리해야 합니다. Config 요금은 기록된 구성 항목 수, 활성 규칙 평가 수, 적합성 팩 평가 수를 기준으로 부과됩니다. 비용을 줄일 때 살펴볼 항목은 다음과 같습니다.

* 글로벌 리소스는 한 리전에서만 기록하세요. 여러 리전에 중복으로 쌓이는 구성 항목이 줄어듭니다.
* Security Hub CSPM 말고는 Config를 쓰지 않는다면 규정 준수 이력 타임라인을 끄세요. 리소스별 규정 준수 이력을 추적하는 기능으로, 모든 리소스 유형을 기록하면 기본으로 켜져 있습니다.
* CSPM이 지금 검사하지 않는 리소스 유형이라고 해서 기록을 섣불리 끄지 마세요. 제어는 수시로 추가되므로, 범위를 줄인 레코더 때문에 새로 나온 제어에 데이터가 들어가지 않아도 모르고 지나칠 수 있습니다.

오로지 Security Hub CSPM 때문에 AWS Config를 쓰고 있었다면, CSPM이 더는 의존하지 않게 된 뒤 Config를 끄거나 범위를 줄일 수 있습니다. 그 전에 다른 팀이 사용하고 있지 않은지 확인하세요. Config는 CMDB, 사용자 지정 Config 규칙, 적합성 팩, 자동 조치, 감사 증적 수집의 기반이 되는 경우가 많고, 그 담당자는 대개 변경을 진행하는 보안 팀과 다른 조직에 있습니다. 범위를 줄인 뒤가 아니라 줄이기 전에 물어보세요.

어떤 레코더를 쓰든, 활성화된 제어가 검사하는 리소스 유형의 기록이 꺼져 있으면 Security Hub CSPM은 `WARNING` 조사 결과를 생성합니다. 최적화하다가 생긴 빈틈을 알려 주는 안전망으로 활용하세요.

놓치기 쉬운 과금 항목이 하나 있습니다. AWS Config는 Security Hub CSPM 30일 무료 평가판에 포함되지 않습니다. 보안 표준을 활성화하는 순간부터, CSPM 자체는 아직 무료여도 그 뒤에서 쓰이는 Config 사용량에는 비용이 발생합니다.

자세한 내용은 [Optimize AWS Config for AWS Security Hub](https://aws.amazon.com/blogs/security/optimize-aws-config-for-aws-security-hub-to-effectively-manage-your-cloud-security-posture/)를 참고하세요.

## 참고 자료

### 워크숍

* [Activation Days](https://awsactivationdays.splashthat.com/)
* [Threat Detection and Response workshop](https://catalog.workshops.aws/security/en-US)
* [Amazon Detective workshop](https://catalog.workshops.aws/detective)
* [EKS security workshop](https://catalog.workshops.aws/containersecurity)
* [Amazon Macie workshop](https://catalog.workshops.aws/data-discovery)

### 동영상

* [Customize and contextualize security with AWS Security Hub](https://www.youtube.com/watch?v=nghb507nVtM&list=PLB3flZ7qA4xu__uOEfpc-coXm04swNWva&index=2&pp=iAQB)
* [AWS Security Hub - Bidirectional integration with ServiceNow ITSM](https://www.youtube.com/watch?v=OYTi0sjEggE)
* [Re:inforce Security Hub Automation Rules](https://www.youtube.com/watch?v=t10Mgi8ZgVw)
* [AWS Security Hub integration with AWS Control Tower](https://www.youtube.com/watch?v=Ev3giJRpHWw&list=PLhr1KZpdzukfJzNDd8eCJH_TGg24ZTwP6&index=2&pp=iAQB)
* [AWS Security Hub automation rules](https://www.youtube.com/watch?v=XaMfO_MERH8&list=PLhr1KZpdzukfJzNDd8eCJH_TGg24ZTwP6&index=23&pp=iAQB)
* [Using Security Hub finding history feature](https://www.youtube.com/watch?v=mz_yRIDxX5M&list=PLhr1KZpdzukfJzNDd8eCJH_TGg24ZTwP6&index=28&pp=iAQB)
* [Subscribing to Security Hub announcements](https://www.youtube.com/watch?v=iolGhikAigw&list=PLhr1KZpdzukfJzNDd8eCJH_TGg24ZTwP6&index=70&t=2s&pp=iAQB)
* [Visualize Security Hub findings using Amazon Quicksight](https://www.youtube.com/watch?v=qfBptS8qogE&list=PLhr1KZpdzukfJzNDd8eCJH_TGg24ZTwP6&index=86&t=2s&pp=iAQB)
* [Cross-region finding aggregation](https://www.youtube.com/watch?v=KcRmxehmRvk&list=PLhr1KZpdzukfJzNDd8eCJH_TGg24ZTwP6&index=93&pp=iAQB)
* [Bidirectional integration with Atlassian Jira Service Management](https://www.youtube.com/watch?v=uEKwu0M8S3M&list=PLhr1KZpdzukfJzNDd8eCJH_TGg24ZTwP6&index=97&t=1s&pp=iAQB)

### 블로그

* [Optimize AWS Config for AWS Security Hub to effectively manage your cloud security posture](https://aws.amazon.com/blogs/security/optimize-aws-config-for-aws-security-hub-to-effectively-manage-your-cloud-security-posture/)
* [Consolidating controls in Security Hub: The new controls view and consolidated findings](https://aws.amazon.com/blogs/security/consolidating-controls-in-security-hub-the-new-controls-view-and-consolidated-findings/)
* [AWS Security Hub launches a new capability for automating actions to update findings](https://aws.amazon.com/blogs/security/aws-security-hub-launches-a-new-capability-for-automating-actions-to-update-findings/)
* [Get details on security finding changes with the new Finding History feature in Security Hub](https://aws.amazon.com/blogs/security/get-details-on-security-finding-changes-with-the-new-finding-history-feature-in-security-hub/)
* [Three recurring Security Hub usage patterns and how to deploy them](https://aws.amazon.com/blogs/security/three-recurring-security-hub-usage-patterns-and-how-to-deploy-them/)
* [How to subscribe to the new Security Hub Announcements topic for Amazon SNS](https://aws.amazon.com/blogs/security/how-to-subscribe-to-the-new-security-hub-announcements-topic-for-amazon-sns/)
* [How to export AWS Security Hub findings to CSV format](https://aws.amazon.com/blogs/security/how-to-export-aws-security-hub-findings-to-csv-format/)
* [Automatically block suspicious DNS activity with Amazon GuardDuty and Route 53 Resolver DNS Firewall](https://aws.amazon.com/blogs/security/automatically-block-suspicious-dns-activity-with-amazon-guardduty-and-route-53-resolver-dns-firewall/)
* [How to build a multi-Region AWS Security Hub analytic pipeline and visualize Security Hub data](https://aws.amazon.com/blogs/security/how-to-build-a-multi-region-aws-security-hub-analytic-pipeline/)
* [How to enrich AWS Security Hub findings with account metadata](https://aws.amazon.com/blogs/security/how-to-enrich-aws-security-hub-findings-with-account-metadata/)
